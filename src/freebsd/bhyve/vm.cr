module FreeBSD::Bhyve
  # Where the kernel lists VMs (one device per VM).
  VMM_DIR = "/dev/vmm"

  # How `VM#suspend` stops a VM (`enum vm_suspend_how`).
  enum SuspendHow
    Reset       = 1
    PowerOff    = 2
    Halt        = 3
    TripleFault = 4
  end

  # The vCPU topology of a VM.
  record Topology, sockets : UInt16, cores : UInt16, threads : UInt16, max_cpus : UInt16 do
    # vCPUs the topology can hold.
    def cpus : Int32
      sockets.to_i * cores * threads
    end
  end

  # A virtual machine as the kernel knows it (`/dev/vmm/<name>`): its
  # memory, vCPUs and statistics. Devices (disks, network, console) belong
  # to the bhyve(8) process running it, see `Guest`.
  #
  # A VM outlives the process that created it until it is destroyed
  # (`#destroy`, `bhyvectl --destroy`, or `destroy_on_poweroff`).
  class VM
    getter name : String
    @ctx : LibVmmapi::Vmctx

    # Name rules of vmm(4): 1 to 229 bytes, no `/`.
    def self.valid_name?(name : String) : Bool
      !name.empty? && name.bytesize <= 229 && !name.includes?('/') && !name.includes?('\0') &&
        name != "." && name != ".."
    end

    # :nodoc:
    def self.check_name!(name : String) : Nil
      raise InvalidError.new("vm", "invalid VM name #{name.inspect}") unless valid_name?(name)
    end

    # Names of all VMs.
    def self.names : Array(String)
      {% unless flag?(:freebsd) %}
        raise UnsupportedPlatformError.new
      {% end %}
      return [] of String unless Dir.exists?(VMM_DIR)
      Dir.children(VMM_DIR).sort!
    end

    # Every VM (opening each; VMs that vanish meanwhile are skipped).
    def self.all : Array(VM)
      names.compact_map { |name| open?(name) }
    end

    def self.exists?(name : String) : Bool
      valid_name?(name) && File.exists?(File.join(VMM_DIR, name))
    end

    # Opens an existing VM. Raises `NotFoundError`.
    def self.open(name : String) : VM
      open?(name) || raise NotFoundError.new("vm_open", "no VM #{name.inspect}", Errno::ENOENT)
    end

    def self.open?(name : String) : VM?
      check_name!(name)
      {% if flag?(:freebsd) %}
        ctx = LibVmmapi.vm_open(name)
        if ctx.null?
          errno = Errno.value
          return nil if errno.enoent?
          raise Error.from_errno("vm_open", errno, name)
        end
        new(name, ctx)
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # Creates an empty VM (no memory, no vCPUs running), like
    # `bhyvectl --create`. bhyve(8) and bhyveload(8) set it up.
    def self.create(name : String) : VM
      check_name!(name)
      {% if flag?(:freebsd) %}
        if LibVmmapi.vm_create(name) != 0
          raise Error.from_errno("vm_create", Errno.value, name)
        end
        open(name)
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    protected def initialize(@name : String, @ctx : LibVmmapi::Vmctx)
      @closed = false
    end

    def closed? : Bool
      @closed
    end

    private def ctx : LibVmmapi::Vmctx
      raise InvalidError.new("vm", "VM #{@name} is closed") if @closed
      @ctx
    end

    # Releases the handle (the VM keeps running).
    def close : Nil
      return if @closed
      {% if flag?(:freebsd) %}
        LibVmmapi.vm_close(@ctx)
      {% end %}
      @closed = true
    end

    def finalize
      close
    end

    # True while the VM exists.
    def exists? : Bool
      VM.exists?(@name)
    end

    # Destroys the VM; a bhyve(8) process running it exits.
    def destroy : Nil
      {% if flag?(:freebsd) %}
        LibVmmapi.vm_destroy(ctx)
      {% end %}
      @closed = true
    end

    # Stops the VM (the bhyve(8) process running it exits with the matching
    # `ExitReason`).
    def suspend(how : SuspendHow) : Nil
      {% if flag?(:freebsd) %}
        if LibVmmapi.vm_suspend(ctx, how.value) != 0
          raise Error.from_errno("vm_suspend", Errno.value, @name)
        end
      {% end %}
    end

    # Hard power off, like pulling the plug (`bhyvectl --force-poweroff`).
    def poweroff : Nil
      suspend(SuspendHow::PowerOff)
    end

    # Hard reset (`bhyvectl --force-reset`).
    def reset : Nil
      suspend(SuspendHow::Reset)
    end

    def halt : Nil
      suspend(SuspendHow::Halt)
    end

    # The vCPU topology (`cpus` / `sockets` / `cores` / `threads`).
    def topology : Topology
      {% if flag?(:freebsd) %}
        sockets = cores = threads = maxcpus = 0_u16
        if LibVmmapi.vm_get_topology(ctx, pointerof(sockets), pointerof(cores), pointerof(threads), pointerof(maxcpus)) != 0
          raise Error.from_errno("vm_get_topology", Errno.value, @name)
        end
        Topology.new(sockets, cores, threads, maxcpus)
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # IDs of the vCPUs that run (empty before bhyve(8) starts them).
    def active_cpus : Array(Int32)
      cpuset(:active)
    end

    # IDs of the vCPUs that are suspended.
    def suspended_cpus : Array(Int32)
      cpuset(:suspended)
    end

    private def cpuset(which : Symbol) : Array(Int32)
      {% if flag?(:freebsd) %}
        set = LibVmmapi::Cpuset.new
        result = which == :active ? LibVmmapi.vm_active_cpus(ctx, pointerof(set)) : LibVmmapi.vm_suspended_cpus(ctx, pointerof(set))
        raise Error.from_errno("vm_#{which}_cpus", Errno.value, @name) if result != 0
        ids = [] of Int32
        set.bits.each_with_index do |word, index|
          64.times { |bit| ids << index * 64 + bit if word.bit(bit) == 1 }
        end
        ids
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # Guest memory in bytes (the system memory segments; 0 before bhyve(8)
    # or bhyveload(8) sets it up).
    def memory : UInt64
      {% if flag?(:freebsd) %}
        total = 0_u64
        # vm_get_memseg strlcpy()s the segment name and fails unless it fits,
        # so it needs a real buffer even when the name is not wanted.
        name = Bytes.new(256)
        8.times do |segment| # VM_SYSMEM .. VM_MAXSYSMEM (one per NUMA domain)
          length = LibC::SizeT.new(0)
          next if LibVmmapi.vm_get_memseg(ctx, segment, pointerof(length), name.to_unsafe.as(LibC::Char*), name.size) != 0
          total += length
        end
        total
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # The kernel's counters for one vCPU (`bhyvectl --get-stats`), by
    # description ("number of times hlt was intercepted", …).
    def stats(vcpu : Int32 = 0) : Hash(String, UInt64)
      {% if flag?(:freebsd) %}
        handle = LibVmmapi.vm_vcpu_open(ctx, vcpu)
        raise Error.from_errno("vm_vcpu_open", Errno.value, "#{@name} vcpu #{vcpu}") if handle.null?
        begin
          count = 0
          tv = LibVmmapi::Timeval.new
          values = LibVmmapi.vm_get_stats(handle, pointerof(tv), pointerof(count))
          raise Error.from_errno("vm_get_stats", Errno.value, @name) if values.null?
          stats = {} of String => UInt64
          count.times do |index|
            desc = LibVmmapi.vm_get_stat_desc(ctx, index)
            stats[desc.null? ? "stat #{index}" : String.new(desc)] = values[index]
          end
          stats
        ensure
          LibVmmapi.vm_vcpu_close(handle)
        end
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # The time of the guest's real time clock.
    def rtc_time : Time
      {% if flag?(:freebsd) %}
        seconds = LibC::TimeT.new(0)
        raise Error.from_errno("vm_rtc_gettime", Errno.value, @name) if LibVmmapi.vm_rtc_gettime(ctx, pointerof(seconds)) != 0
        Time.unix(seconds.to_i64)
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    def rtc_time=(time : Time) : Time
      {% if flag?(:freebsd) %}
        raise Error.from_errno("vm_rtc_settime", Errno.value, @name) if LibVmmapi.vm_rtc_settime(ctx, LibC::TimeT.new(time.to_unix)) != 0
      {% end %}
      time
    end

    def to_s(io : IO) : Nil
      io << @name
    end

    def inspect(io : IO) : Nil
      io << "#<FreeBSD::Bhyve::VM " << @name << '>'
    end
  end
end
