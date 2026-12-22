require "./api"
require "./policy"
require "../../bhyve"
require "../../bhyve/rctl"
require "../../net"
require "../../procstat"
require "../../safe_fs"
require "../../sysctl"

module FreeBSD::Services::Bhyve
  # The bhyve service: wraps `FreeBSD::Bhyve` (`spec`, `Guest`, `VM`),
  # `FreeBSD::Rctl`, `FreeBSD::Net` and `FreeBSD::Procstat`. It runs as a root
  # process without `cap_enter` (vmm(4), nmdm(4), rctl and `/dev/zvol` need
  # root). A request never names a path: the client sends the guest's
  # parameters and the descriptor of the seed image; the service decides the
  # disk, console and options, and checks the tap belongs to the guest.
  #
  # Guests are supervised in fibers (a reboot starts the guest again) and
  # outlive the client: `on_edge_closed` leaves them running, so a restarted
  # client takes them over with `running`. With `Policy#adopt`, guests that
  # run when the service itself (re)starts are found again (the VM in
  # `/dev/vmm`, the bhyve process by its command line) and supervised; the
  # service can then be `restart: :on_failure`.
  #
  # ```
  # policy = FreeBSD::Services::Bhyve::Policy.new(name: /[a-z][a-z0-9-]{0,30}/,
  #   disk: FreeBSD::Services::Bhyve::Policy.zvol("tank/vm"), bridge: "vmswitch",
  #   tap_description_prefix: "fbsd-hv:", cpus: 1..64, memory_min: "128M", memory_max: "256G",
  #   max_guests: 1024, seed_dir: "/var/db/fbsd-hv/seed")
  # server = FreeBSD::Services::Bhyve::Server.new(policy)
  # ```
  class Server < Api::Handler
    # One guest the service looks after.
    # :nodoc:
    class Entry
      getter name : String
      property guest : ::FreeBSD::Bhyve::Guest? = nil
      property pid : Int64 = 0_i64
      property? stop_requested = false
      getter done = Channel(Nil).new

      def initialize(@name : String)
      end

      def finished? : Bool
        @done.closed?
      end
    end

    getter policy : Policy
    @warned_racct = false

    def initialize(@policy : Policy = Policy.new)
      @guests = {} of String => Entry
      @lock = Mutex.new
      adopt_running if @policy.adopt? && @policy.configured?
    end

    def start(machine : Machine, seed : IO::FileDescriptor) : Nil
      bytes = @policy.check!(machine)
      check_tap!(machine)
      entry = Entry.new(machine.name)
      @lock.synchronize do
        raise Api::Invalid.new(reason: "#{machine.name} is already running") if @guests.has_key?(machine.name)
        raise Api::Invalid.new(reason: "too many guests (limit #{@policy.max_guests})") if @guests.size >= @policy.max_guests
        @guests[machine.name] = entry
      end
      begin
        copy_seed(machine.name, seed)
        refuse_foreign(machine.name)
        destroy_leftover(machine.name)
        wait_for_disk(machine.name)
        warn_racct
        spec = @policy.spec(machine, bytes, @policy.seed_path(machine.name))
        started = Channel(Exception?).new(1)
        spawn(name: "bhyve #{machine.name}") { supervise(entry, spec, started) }
        if error = started.receive
          log("start", machine.name, error)
          raise Api::Failed.new(operation: "start")
        end
      rescue ex
        @lock.synchronize { @guests.delete(machine.name) }
        raise ex
      end
      nil
    end

    def console(name : String) : IO::FileDescriptor
      @policy.configured!
      name = @policy.name!(name)
      path = @policy.console_path(name, 'B')
      fd = LibC.open(path, LibC::O_RDWR | ::FreeBSD::SafeFS::O_NONBLOCK | ::FreeBSD::SafeFS::O_NOCTTY | ::FreeBSD::SafeFS::O_CLOEXEC)
      if fd < 0
        log("console", name, RuntimeError.from_errno("open #{path}"))
        raise Api::Failed.new(operation: "console")
      end
      io = IO::FileDescriptor.new(fd, blocking: false)
      begin
        io.raw!
      rescue IO::Error
        # not a terminal (a test double): hand it over as it is
      end
      io
    end

    def stop(name : String, timeout_seconds : Int32, force : Bool) : Bool
      @policy.configured!
      name = @policy.name!(name)
      raise Api::Invalid.new(reason: "timeout_seconds out of range (0..600)") unless 0 <= timeout_seconds <= 600
      entry = @lock.synchronize { @guests[name]? } || return true
      stop_entry(entry, timeout_seconds.seconds, force)
    end

    def destroy(name : String) : Nil
      @policy.configured!
      name = @policy.name!(name)
      return if @lock.synchronize { @guests.has_key?(name) }
      ::FreeBSD::Bhyve.find(name).try { |machine| machine.destroy rescue nil }
      File.delete?(@policy.seed_path(name))
      nil
    end

    def shutdown_all : Nil
      entries = @lock.synchronize { @guests.values }
      done = Channel(Nil).new
      entries.each do |entry|
        spawn do
          stop_entry(entry, @policy.shutdown_timeout, true)
        ensure
          done.send(nil)
        end
      end
      entries.size.times { done.receive }
    end

    def running : Array(Running)
      @lock.synchronize do
        @guests.values.compact_map do |entry|
          Running.new(entry.name, entry.pid) if entry.pid > 0 && !entry.finished?
        end
      end
    end

    # ---- internals ----

    private def check_tap!(machine : Machine) : Nil
      iface = ::FreeBSD::Net.interface?(machine.tap)
      unless iface && iface.kind == "tap" && iface.description == @policy.description(machine.name)
        raise Api::Invalid.new(reason: "#{machine.tap} is not the tap of #{machine.name}")
      end
      bridge = ::FreeBSD::Net.interface?(@policy.bridge)
      unless bridge && bridge.members.includes?(machine.tap)
        raise Api::Invalid.new(reason: "#{machine.tap} is not a member of #{@policy.bridge}")
      end
    rescue ex : ::FreeBSD::Net::Error
      log("check_tap", machine.name, ex)
      raise Api::Failed.new(operation: "start")
    end

    # Copies at most `max_seed` bytes of *seed* into the service's own
    # directory (root-only): no path of the client is opened.
    # :nodoc:
    def copy_seed(name : String, seed : IO::FileDescriptor) : Nil
      info = File.info(@policy.seed_dir)
      unless info.directory? && info.owner_id == "0" && (info.permissions.value & 0o077) == 0
        log("seed_dir", name, RuntimeError.new("#{@policy.seed_dir} must be a directory of root with mode 0700"))
        raise Api::Failed.new(operation: "start")
      end
      raise Api::Invalid.new(reason: "the seed image is not a file") unless seed.info.type.file?
      path = @policy.seed_path(name)
      tmp = "#{path}.#{Random::Secure.hex(6)}.tmp"
      begin
        File.open(tmp, "w", perm: 0o600) do |file|
          copied = IO.copy(IO::Sized.new(seed, read_size: @policy.max_seed), file)
          raise Api::Invalid.new(reason: "the seed image is larger than #{@policy.max_seed} bytes") if seed.read(Bytes.new(1)) > 0
          raise Api::Invalid.new(reason: "the seed image is empty") if copied == 0
          file.fsync
        end
        File.rename(tmp, path)
      rescue ex
        File.delete?(tmp)
        raise ex
      end
    rescue ex : IO::Error | File::Error
      log("seed", name, ex)
      raise Api::Failed.new(operation: "start")
    end

    # A bhyve process the service does not know still runs this guest:
    # destroying its VM would power it off hard.
    private def refuse_foreign(name : String) : Nil
      if bhyve_process(name)
        raise Api::Invalid.new(reason: "#{name} runs outside the service")
      end
    rescue ex : ::FreeBSD::Procstat::Error
      log("refuse_foreign", name, ex)
    end

    # The bhyve process of guest *name*. Once running, bhyve sets its process
    # title to "bhyve: <name>", so the arguments are that one string (or its
    # words); before that the name is the last argument.
    # :nodoc:
    def bhyve_process(name : String, processes = ::FreeBSD::Procstat.processes.select { |process| process.command == "bhyve" })
      processes.find do |candidate|
        arguments = candidate.arguments
        arguments.last? == name || arguments.join(' ') == "bhyve: #{name}"
      end
    end

    # A VM left behind by a killed bhyve (no process of ours runs it).
    private def destroy_leftover(name : String) : Nil
      ::FreeBSD::Bhyve.find(name).try(&.destroy)
    rescue ex : ::FreeBSD::Bhyve::Error
      log("destroy_leftover", name, ex)
      raise Api::Failed.new(operation: "start")
    end

    # A fresh clone's `/dev/zvol` entry lags.
    private def wait_for_disk(name : String) : Nil
      path = (@policy.disk || return).call(name)
      deadline = Time.instant + 5.seconds
      until File.exists?(path)
        raise Api::Invalid.new(reason: "the disk of #{name} does not exist") if Time.instant >= deadline
        sleep 50.milliseconds
      end
    end

    private def warn_racct : Nil
      return if !@policy.rctl? || @warned_racct
      @warned_racct = true
      if ::FreeBSD::Sysctl.get_i64?("kern.racct.enable") == 0
        STDERR.puts "bhyve service: kern.racct.enable is 0, the rctl limits of the guests cannot be applied (set it in /boot/loader.conf)"
      end
    end

    # Runs the guest, starting it again when it reboots, until it stops for
    # good; reports the first start (or its failure) on *started*.
    private def supervise(entry : Entry, spec : ::FreeBSD::Bhyve::Spec, started : Channel(Exception?)) : Nil
      first = true
      reason = "failed: unknown"
      begin
        reuse = false
        loop do
          guest = ::FreeBSD::Bhyve::Guest.launch(spec, Process::Redirect::Pipe, Process::Redirect::Close, 10.seconds, reuse: reuse)
          entry.guest = guest
          entry.pid = guest.pid
          if first
            first = false
            started.send(nil)
          end
          emit_started(entry.name, guest.pid)
          exit_reason = guest.wait
          entry.guest = nil
          entry.pid = 0_i64
          if exit_reason.rebooted? && !entry.stop_requested?
            reuse = true
            next
          end
          guest.destroy rescue nil
          reason = exit_reason.to_s
          break
        end
      rescue ex
        log("run", entry.name, ex)
        if first
          started.send(ex)
        else
          reason = "failed: #{ex.class.name.split("::").last}"
        end
        ::FreeBSD::Bhyve.find(entry.name).try { |machine| machine.destroy rescue nil }
      end
      @lock.synchronize { @guests.delete(entry.name) }
      entry.done.close
      STDERR.puts "bhyve service: #{entry.name} stopped: #{reason}" unless first && reason == "failed: unknown"
      emit_stopped(entry.name, reason) unless first && reason == "failed: unknown"
    end

    # ACPI, then (with *force*) power off, then kill; true when it is gone.
    private def stop_entry(entry : Entry, timeout : Time::Span, force : Bool) : Bool
      entry.stop_requested = true
      power(entry, &.shutdown)
      return true if wait_done(entry, timeout)
      return false unless force
      power(entry, &.poweroff)
      return true if wait_done(entry, 10.seconds)
      power(entry, &.kill)
      wait_done(entry, 10.seconds)
    end

    private def power(entry : Entry, & : ::FreeBSD::Bhyve::Guest ->) : Nil
      if guest = entry.guest
        yield guest
      elsif entry.pid > 0 # adopted: no Guest handle, only the process
        ::FreeBSD::Bhyve.find(entry.name).try { |machine| machine.poweroff rescue nil }
        Process.signal(Signal::TERM, entry.pid) rescue nil
      end
    rescue ex : ::FreeBSD::Bhyve::Error | RuntimeError
      log("power", entry.name, ex)
    end

    private def wait_done(entry : Entry, timeout : Time::Span) : Bool
      return true if entry.finished?
      select
      when entry.done.receive?
        true
      when timeout(timeout)
        entry.finished?
      end
    end

    # Guests that run when the service starts: the VM is in `/dev/vmm`, the
    # bhyve process carries the VM name as its last argument.
    private def adopt_running : Nil
      processes = ::FreeBSD::Procstat.processes.select { |process| process.command == "bhyve" }
      ::FreeBSD::Bhyve.all.each do |machine|
        name = machine.name
        next unless @policy.name.match(name).try { |found| found.begin == 0 && found.end == name.size }
        process = bhyve_process(name, processes) || next
        entry = Entry.new(name)
        entry.pid = process.pid.to_i64
        @guests[name] = entry
        spawn(name: "bhyve adopted #{name}") { watch_adopted(entry) }
      end
    rescue ex
      log("adopt", "", ex)
    end

    private def watch_adopted(entry : Entry) : Nil
      while ::FreeBSD::Procstat.process?(entry.pid.to_i32)
        sleep 1.second
      end
      ::FreeBSD::Bhyve.find(entry.name).try { |machine| machine.destroy rescue nil }
      entry.pid = 0_i64
      @lock.synchronize { @guests.delete(entry.name) }
      entry.done.close
      STDERR.puts "bhyve service: #{entry.name} stopped: adopted guest exited"
      emit_stopped(entry.name, "adopted guest exited")
    end

    private def log(operation : String, name : String, ex : Exception) : Nil
      STDERR.puts "bhyve service: #{operation} #{name}: #{ex.class}: #{ex.message}"
    end
  end
end
