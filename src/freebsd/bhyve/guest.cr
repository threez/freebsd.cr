require "../safe_fs"

module FreeBSD::Bhyve
  # Why a guest stopped: the exit status of bhyve(8).
  enum ExitReason
    Rebooted    = 0 # the guest rebooted; start it again to continue
    PoweredOff  = 1
    Halted      = 2
    TripleFault = 3
    Error       = 4
    Suspended   = 5
    # bhyve was killed by a signal (`Guest#kill`).
    Killed = -1
  end

  # A running guest: the bhyve(8) process and the VM it runs.
  #
  # ```
  # guest = FreeBSD::Bhyve.create "web" do
  #   cpus 2
  #   memory "2G"
  #   uefi
  #   disk "/vm/web.img"
  #   network "tap0"
  #   console "/dev/nmdm0A"
  # end
  # guest.vm.active_cpus # => [0, 1]
  # guest.shutdown       # ACPI power button
  # guest.wait           # => FreeBSD::Bhyve::ExitReason::PoweredOff
  # ```
  class Guest
    getter spec : Spec
    getter process : Process
    @status : Process::Status? = nil
    @errors = IO::Memory.new
    # bhyve's error output is kept only up to this many bytes (the end).
    ERROR_OUTPUT_LIMIT = 64 * 1024
    @error_done = Channel(Nil).new(1)

    def name : String
      @spec.name
    end

    def pid : Int64
      @process.pid
    end

    # Starts `spec`: runs bhyveload(8) first when the spec asks for it, then
    # bhyve(8), and returns once the VM exists. `input` / `output` are the
    # bhyve process's stdin and stdout (the serial ports with `console
    # :stdio`). By default stdin is a pipe this process keeps open (write to
    # it with `#console_input`). Do not give bhyve `/dev/null` (which
    # `Process::Redirect::Close` means for stdin): it is always readable,
    # and bhyve's stdio console then spins on it at full CPU. bhyve's error output is kept for `#error_output`, and for
    # the `GuestError` raised when the guest does not start within
    # `timeout`.
    def self.start(spec : Spec, input : Process::Stdio = Process::Redirect::Pipe,
                   output : Process::Stdio = Process::Redirect::Inherit, timeout : Time::Span = 10.seconds) : Guest
      launch(spec, input, output, timeout, reuse: false)
    end

    # :nodoc:
    # `reuse`: start again on the VM of a guest that rebooted (bhyve
    # reinitializes it), see `Bhyve.run`.
    def self.launch(spec : Spec, input : Process::Stdio, output : Process::Stdio, timeout : Time::Span,
                    reuse : Bool) : Guest
      {% unless flag?(:freebsd) %}
        raise UnsupportedPlatformError.new
      {% end %}
      if reuse
        # Back to power-on state first, so `wait_until_started` sees the
        # vCPUs of the new run, not those left from the last one.
        if handle = VM.open?(spec.name)
          handle.reinit rescue nil
          handle.close
        end
      elsif VM.exists?(spec.name) && spec.loader.nil?
        raise ExistsError.new("bhyve", "VM #{spec.name} exists (destroy it first)")
      end
      run_bhyveload(spec) if spec.loader
      with_secrets_file(spec) do |secrets|
        process = Process.new(BHYVE, spec.to_args(secrets), input: input, output: output, error: Process::Redirect::Pipe)
        guest = new(spec, process)
        guest.apply_limits
        guest.apply_host_cpus
        guest.wait_until_started(timeout)
        guest
      end
    end

    # Yields the path of a 0600 file in a fresh 0700 directory holding the
    # spec's secrets (the VNC password) for `bhyve -k`, so they are not
    # visible in the process list; nil (and no file) without secrets. The
    # file is removed when the block ends, bhyve has read it by then.
    # :nodoc:
    def self.with_secrets_file(spec : Spec, & : String? -> T) : T forall T
      text = spec.secrets_config
      return yield nil unless text
      dir = File.join(Dir.tempdir, "freebsd-bhyve-#{Random::Secure.hex(8)}")
      raise Error.from_errno("mkdir", Errno.value, dir) if LibC.mkdir(dir, 0o700) != 0
      path = File.join(dir, "secrets.conf")
      begin
        SafeFS.write_file(nil, path, text, mode: 0o600, sync: false)
        yield path
      ensure
        File.delete?(path)
        Dir.delete(dir) rescue nil
      end
    end

    protected def initialize(@spec : Spec, @process : Process)
      errors = @errors
      done = @error_done
      if pipe = @process.error?
        spawn do
          Guest.copy_tail(pipe, errors, ERROR_OUTPUT_LIMIT)
          done.send(nil)
        end
      else
        done.send(nil)
      end
    end

    # Copies *source* into *sink*, keeping only the last *limit* bytes.
    # :nodoc:
    def self.copy_tail(source : IO, sink : IO::Memory, limit : Int) : Nil
      buffer = Bytes.new(4096)
      while (count = source.read(buffer)) > 0
        sink.write(buffer[0, count])
        if sink.bytesize > limit
          keep = sink.to_slice[sink.bytesize - limit, limit].dup
          sink.clear
          sink.write(keep)
        end
      end
    rescue IO::Error
    end

    private def self.run_bhyveload(spec : Spec) : Nil
      settings = spec.loader
      return unless settings
      unless spec.numa_domains.empty?
        raise InvalidError.new("bhyveload", "#{spec.name}: NUMA domains need a boot ROM (uefi), not bhyveload")
      end
      disk = settings.disk || spec.disks.first? ||
             raise InvalidError.new("bhyveload", "#{spec.name}: bhyveload needs a disk")
      args = ["-m", spec.memory_size, "-d", disk]
      if console = settings.console
        args.push("-c", console)
      end
      if host_root = settings.host_root
        args.push("-h", host_root)
      end
      settings.environment.each { |pair| args.push("-e", pair) }
      args << spec.name
      errors = IO::Memory.new
      status = Process.run(BHYVELOAD, args, input: Process::Redirect::Close, output: errors, error: errors)
      unless status.success?
        raise GuestError.new("bhyveload", "bhyveload #{spec.name} failed: #{errors.to_s.strip}", status)
      end
    end

    # Adds the spec's rctl limits for the bhyve process; kills it if the
    # kernel refuses one.
    protected def apply_limits : Nil
      return if @spec.limits.empty?
      Rctl.add(@spec.limits.map(&.for(rctl)))
    rescue ex
      destroy rescue nil
      raise ex
    end

    # Bounds the bhyve process to the spec's `host_cpus`; kills it if the
    # kernel refuses.
    protected def apply_host_cpus : Nil
      return unless cpus = @spec.host_cpu_list
      cpuset.pin(cpus)
    rescue ex
      destroy rescue nil
      raise ex
    end

    # The bhyve process as a cpuset target: which host CPUs the guest runs
    # on (`cpuset.cpus`, `cpuset.cpus = "2-3"`). See `FreeBSD::Cpuset`.
    def cpuset : Cpuset::Target
      Cpuset.process(pid)
    end

    # The bhyve process as an rctl subject: what the guest uses on the host
    # (`rctl.usage[:memoryuse]`, `[:pcpu]`) and its limits. See
    # `FreeBSD::Rctl`.
    def rctl : Rctl::Subject
      Rctl.process(pid)
    end

    protected def wait_until_started(timeout : Time::Span) : Nil
      deadline = Time.utc + timeout
      until VM.exists?(name) && !vm_has_no_cpus?
        if @process.terminated?
          status = wait_status
          raise GuestError.new("bhyve", "bhyve #{name} exited at start (status #{status.exit_code? || status}): #{error_output.strip}", status)
        end
        if Time.utc > deadline
          kill rescue nil
          raise GuestError.new("bhyve", "bhyve #{name} did not start within #{timeout}: #{error_output.strip}")
        end
        sleep 20.milliseconds
      end
    end

    private def vm_has_no_cpus? : Bool
      handle = VM.open?(name)
      return true unless handle
      begin
        handle.active_cpus.empty?
      ensure
        handle.close
      end
    rescue Error
      true
    end

    # The VM the guest runs in.
    def vm : VM
      VM.open(name)
    end

    # True while bhyve runs.
    def running? : Bool
      !@process.terminated?
    end

    # Waits for bhyve to exit and tells why it did.
    def wait : ExitReason
      status = wait_status
      if status.signal_exit?
        ExitReason::Killed
      else
        ExitReason.from_value?(status.exit_code) || ExitReason::Error
      end
    end

    # Waits at most `timeout`; nil while still running.
    def wait(timeout : Time::Span) : ExitReason?
      deadline = Time.utc + timeout
      while running?
        return if Time.utc > deadline
        sleep 20.milliseconds
      end
      wait
    end

    private def wait_status : Process::Status
      @status ||= begin
        status = @process.wait
        @error_done.receive
        status
      end
    end

    # The write end of bhyve's stdin, when `start` made it a pipe (the
    # default): what is written there reaches a `console :stdio` serial
    # port.
    def console_input : IO?
      @process.input?
    end

    # What bhyve wrote to its error output so far.
    def error_output : String
      @errors.to_s
    end

    # Asks the guest to shut down: bhyve presses the ACPI power button
    # (SIGTERM). The guest OS decides what happens; `#wait` for it.
    def shutdown : Nil
      @process.signal(Signal::TERM) if running?
    end

    # Hard power off (the guest gets no say); bhyve exits with
    # `PoweredOff`.
    def poweroff : Nil
      with_vm(&.poweroff)
    end

    # Hard reset; bhyve exits with `Rebooted`.
    def reset : Nil
      with_vm(&.reset)
    end

    private def with_vm(& : VM ->) : Nil
      handle = vm
      begin
        yield handle
      ensure
        handle.close
      end
    end

    # Kills bhyve (SIGKILL) and waits for it. The VM stays until `#destroy`.
    def kill : Nil
      if running?
        @process.signal(Signal::KILL) rescue nil
      end
      wait_status
    end

    # Stops bhyve if it runs and destroys the VM.
    def destroy : Nil
      kill
      VM.open?(name).try(&.destroy)
    end

    def inspect(io : IO) : Nil
      io << "#<FreeBSD::Bhyve::Guest " << name << " pid=" << pid << (running? ? " running" : " stopped") << '>'
    end
  end

  # Declares a VM with the DSL and starts it (see `Spec` and
  # `Guest.start`).
  def self.create(name : String, input : Process::Stdio = Process::Redirect::Pipe,
                  output : Process::Stdio = Process::Redirect::Inherit, timeout : Time::Span = 10.seconds, &) : Guest
    spec = Spec.new(name)
    with spec yield spec
    Guest.start(spec, input: input, output: output, timeout: timeout)
  end

  # Starts a spec built earlier.
  def self.start(spec : Spec, input : Process::Stdio = Process::Redirect::Pipe,
                 output : Process::Stdio = Process::Redirect::Inherit, timeout : Time::Span = 10.seconds) : Guest
    Guest.start(spec, input: input, output: output, timeout: timeout)
  end

  # Starts `spec`, yields the guest, and always destroys the VM afterwards
  # (an ephemeral VM).
  def self.with(spec : Spec, input : Process::Stdio = Process::Redirect::Pipe,
                output : Process::Stdio = Process::Redirect::Inherit, timeout : Time::Span = 10.seconds, & : Guest -> T) : T forall T
    guest = Guest.start(spec, input: input, output: output, timeout: timeout)
    begin
      yield guest
    ensure
      guest.destroy
    end
  end

  # Runs `spec` the way vm-bhyve does: starts it, yields the guest of every
  # start, and starts it again (on the same VM) whenever the guest reboots.
  # Returns why the guest stopped for good; the VM is destroyed then unless
  # `destroy: false`. If the block raises, the guest is destroyed.
  #
  # ```
  # reason = FreeBSD::Bhyve.run(spec) do |guest|
  #   puts "started #{guest.name} (pid #{guest.pid})"
  # end
  # reason # => FreeBSD::Bhyve::ExitReason::PoweredOff
  # ```
  def self.run(spec : Spec, input : Process::Stdio = Process::Redirect::Pipe,
               output : Process::Stdio = Process::Redirect::Inherit, timeout : Time::Span = 10.seconds,
               destroy : Bool = true, & : Guest ->) : ExitReason
    reuse = false
    loop do
      guest = Guest.launch(spec, input, output, timeout, reuse: reuse)
      begin
        yield guest
        reason = guest.wait
      rescue ex
        guest.destroy rescue nil
        raise ex
      end
      unless reason.rebooted?
        guest.destroy if destroy
        return reason
      end
      reuse = true
    end
  end

  # Runs `spec`, restarting it on every reboot, until it stops for good
  # (see the block form).
  def self.run(spec : Spec, input : Process::Stdio = Process::Redirect::Pipe,
               output : Process::Stdio = Process::Redirect::Inherit, timeout : Time::Span = 10.seconds,
               destroy : Bool = true) : ExitReason
    run(spec, input, output, timeout, destroy) { }
  end

  # Every VM.
  def self.all : Array(VM)
    VM.all
  end

  # The VM `name`, or nil.
  def self.find(name : String) : VM?
    VM.valid_name?(name) ? VM.open?(name) : nil
  end

  def self.exists?(name : String) : Bool
    VM.exists?(name)
  end

  # True when vmm.ko is loaded (`kldload vmm`) or built into the kernel.
  def self.available? : Bool
    {% if flag?(:freebsd) %}
      Kld.loaded?("vmm") rescue false
    {% else %}
      false
    {% end %}
  end
end
