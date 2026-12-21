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

  # Memory segment ids (<dev/vmm/vmm_mem.h>): system memory has one
  # segment per NUMA domain (0..7), then the boot ROM, framebuffer and PCI
  # option ROM.
  enum MemorySegmentKind
    SystemMemory
    BootRom
    Framebuffer
    PciRom

    # :nodoc:
    def self.from_id(id : Int32) : self
      case id
      when 0...8 then SystemMemory
      when 8     then BootRom
      when 9     then Framebuffer
      else            PciRom
      end
    end
  end

  # A memory segment of a VM (`bhyvectl --get-memseg`): guest memory, the
  # boot ROM, the framebuffer.
  record MemorySegment, id : Int32, name : String, size : UInt64 do
    def kind : MemorySegmentKind
      MemorySegmentKind.from_id(id)
    end

    # The NUMA domain of a system memory segment.
    def domain : Int32?
      id < 8 ? id : nil
    end
  end

  # Where a memory segment is mapped in guest physical memory
  # (`bhyvectl --get-memmap`).
  record MemoryMapping, address : UInt64, size : UInt64, segment : Int32, offset : Int64,
    protection : Int32, flags : Int32 do
    # The end of the range (exclusive).
    def end_address : UInt64
      address + size
    end

    def includes?(gpa : UInt64) : Bool
      address <= gpa < end_address
    end

    def kind : MemorySegmentKind
      MemorySegmentKind.from_id(segment)
    end

    # The guest may write to it.
    def writable? : Bool
      protection & 0x02 != 0
    end

    # The memory is wired (VM_MEMMAP_F_WIRED).
    def wired? : Bool
      flags & 0x01 != 0
    end

    # The range is mapped through the IOMMU for pass-through devices.
    def iommu? : Bool
      flags & 0x02 != 0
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

    # Name rules of vmm(4): 1 to 229 bytes, no `/`. A name must not start
    # with `-`: it is the last argument of bhyve(8) and bhyveload(8) and
    # would be read as an option.
    def self.valid_name?(name : String) : Bool
      !name.empty? && name.bytesize <= 229 && !name.includes?('/') && !name.includes?('\0') &&
        !name.starts_with?('-') && name != "." && name != ".."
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
        # libvmmapi opens /dev/vmm/<name> without O_CLOEXEC; a bhyve, a
        # bhyveload or a jailed process started later must not inherit it.
        fd = LibVmmapi.vm_get_device_fd(ctx)
        LibC.fcntl(fd, LibC::F_SETFD, LibC::FD_CLOEXEC) if fd >= 0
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

    # :nodoc:
    def ctx : LibVmmapi::Vmctx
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

    # Resets a stopped VM (its bhyve exited after a reboot, or `#suspend`)
    # to power-on state: no active vCPUs, memory kept. bhyve(8) does this
    # itself when it starts on an existing VM.
    def reinit : Nil
      {% if flag?(:freebsd) %}
        raise Error.from_errno("vm_reinit", Errno.value, @name) if LibVmmapi.vm_reinit(ctx) != 0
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
        result = case which
                 when :active    then LibVmmapi.vm_active_cpus(ctx, pointerof(set))
                 when :suspended then LibVmmapi.vm_suspended_cpus(ctx, pointerof(set))
                 else                 LibVmmapi.vm_debug_cpus(ctx, pointerof(set))
                 end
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

    # The memory segments of the VM (`bhyvectl --get-memseg`).
    def memory_segments : Array(MemorySegment)
      {% if flag?(:freebsd) %}
        name = Bytes.new(256)
        (0...11).compact_map do |id| # VM_SYSMEM .. VM_PCIROM
          length = LibC::SizeT.new(0)
          name[0] = 0_u8
          next if LibVmmapi.vm_get_memseg(ctx, id, pointerof(length), name.to_unsafe.as(LibC::Char*), name.size) != 0
          next if length == 0
          MemorySegment.new(id, String.new(name.to_unsafe), length.to_u64)
        end
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # The guest physical address space: where each memory segment is mapped
    # (`bhyvectl --get-memmap`), in address order.
    def memory_map : Array(MemoryMapping)
      {% if flag?(:freebsd) %}
        mappings = [] of MemoryMapping
        gpa = 0_u64
        loop do
          segid = prot = flags = 0
          offset = 0_i64
          length = LibC::SizeT.new(0)
          break if LibVmmapi.vm_mmap_getnext(ctx, pointerof(gpa), pointerof(segid), pointerof(offset), pointerof(length), pointerof(prot), pointerof(flags)) != 0
          mappings << MemoryMapping.new(gpa, length.to_u64, segid, offset, prot, flags)
          gpa += length
        end
        mappings
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # Creates `size` bytes of guest memory (below 3 GiB, the rest above
    # 4 GiB), as bhyveload(8) and bhyve(8) do before they load anything.
    # Only for a VM made with `VM.create` that has no memory yet.
    def setup_memory(size : Int) : Nil
      {% if flag?(:freebsd) %}
        raise InvalidError.new("vm_setup_memory", "#{@name}: size must be positive") unless size > 0
        if LibVmmapi.vm_setup_memory(ctx, LibC::SizeT.new(size), 1) != 0 # VM_MMAP_ALL
          raise Error.from_errno("vm_setup_memory", Errno.value, @name)
        end
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # Reads `size` bytes of guest physical memory at `address`. The range
    # must lie in system memory (see `#memory_map`); raises `InvalidError`
    # otherwise.
    def read_memory(address : Int, size : Int) : Bytes
      bytes = Bytes.new(size)
      each_guest_chunk(address.to_u64, size.to_u64, writable: false) do |pointer, offset, length|
        pointer.copy_to(bytes.to_unsafe + offset, length)
      end
      bytes
    end

    # Writes `data` to guest physical memory at `address` (system memory
    # only).
    def write_memory(address : Int, data : Bytes) : Nil
      each_guest_chunk(address.to_u64, data.size.to_u64, writable: true) do |pointer, offset, length|
        pointer.copy_from(data.to_unsafe + offset, length)
      end
    end

    # Maps the parts of [address, address + size) one system memory mapping
    # at a time from /dev/vmm/<name> (whose mmap offsets are guest physical
    # addresses) and yields each.
    private def each_guest_chunk(address : UInt64, size : UInt64, writable : Bool, & : UInt8*, Int32, Int32 ->) : Nil
      {% if flag?(:freebsd) %}
        return if size == 0
        mappings = memory_map.select { |mapping| mapping.kind.system_memory? }
        fd = LibVmmapi.vm_get_device_fd(ctx)
        page = LibC::SizeT.new(4096)
        done = 0_u64
        while done < size
          gpa = address + done
          mapping = mappings.find(&.includes?(gpa)) ||
                    raise InvalidError.new("guest memory", "#{@name}: 0x#{gpa.to_s(16)} is not in guest system memory", Errno::EFAULT)
          length = Math.min(size - done, mapping.end_address - gpa)
          base = gpa & ~(page.to_u64 - 1)
          span = LibC::SizeT.new(gpa - base + length)
          prot = writable ? LibC::PROT_READ | LibC::PROT_WRITE : LibC::PROT_READ
          pointer = LibC.mmap(nil, span, prot, LibC::MAP_SHARED, fd, LibC::OffT.new(base))
          raise Error.from_errno("mmap", Errno.value, "#{@name} guest memory 0x#{gpa.to_s(16)}") if pointer == LibC::MAP_FAILED
          begin
            yield pointer.as(UInt8*) + (gpa - base), done.to_i32, length.to_i32
          ensure
            LibC.munmap(pointer, span)
          end
          done += length
        end
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # True when the guest memory is wired (`memory.wired`, `-S`).
    def wired? : Bool
      {% if flag?(:freebsd) %}
        memory_map.any?(&.wired?)
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # vCPU `id` (registers, capabilities, …), see `Vcpu`.
    def vcpu(id : Int) : Vcpu
      max = topology.max_cpus
      raise InvalidError.new("vcpu", "#{@name}: vCPU #{id} out of range 0..#{max - 1}") unless 0 <= id < max
      Vcpu.new(self, id.to_i32)
    end

    # The running vCPUs (`#active_cpus`) as `Vcpu`s.
    def vcpus : Array(Vcpu)
      active_cpus.map { |id| Vcpu.new(self, id) }
    end

    # IDs of the vCPUs stopped for a debugger (`Vcpu#suspend`,
    # `#suspend_cpus`; `bhyvectl --get-debug-cpus`).
    def debug_cpus : Array(Int32)
      cpuset(:debug)
    end

    # Stops every vCPU for a debugger; `#resume_cpus` lets them run again.
    def suspend_cpus : Nil
      {% if flag?(:freebsd) %}
        raise Error.from_errno("vm_suspend_all_cpus", Errno.value, @name) if LibVmmapi.vm_suspend_all_cpus(ctx) != 0
      {% end %}
    end

    def resume_cpus : Nil
      {% if flag?(:freebsd) %}
        raise Error.from_errno("vm_resume_all_cpus", Errno.value, @name) if LibVmmapi.vm_resume_all_cpus(ctx) != 0
      {% end %}
    end

    # A byte of the guest's RTC NVRAM (CMOS; `bhyvectl --get-rtc-nvram`).
    # Offsets 0x0e..0x7f; the clock registers below are `#rtc_time`.
    def rtc_nvram(offset : Int) : UInt8
      {% if flag?(:freebsd) %}
        value = 0_u8
        raise Error.from_errno("vm_rtc_read", Errno.value, "#{@name} offset #{offset}") if LibVmmapi.vm_rtc_read(ctx, offset, pointerof(value)) != 0
        value
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # Writes a byte of the RTC NVRAM.
    def set_rtc_nvram(offset : Int, value : UInt8) : UInt8
      {% if flag?(:freebsd) %}
        raise Error.from_errno("vm_rtc_write", Errno.value, "#{@name} offset #{offset}") if LibVmmapi.vm_rtc_write(ctx, offset, value) != 0
      {% end %}
      value
    end

    # Releases a pass-through device from the VM (`"2/0/0"`,
    # `bhyvectl --unassign-pptdev`), e.g. after bhyve was killed.
    def unassign_pptdev(address : String) : Nil
      parts = address.split('/').map(&.to_i?)
      unless parts.size == 3 && parts.all?
        raise InvalidError.new("vm_unassign_pptdev", "#{@name}: address must be bus/slot/function")
      end
      {% if flag?(:freebsd) %}
        bus, slot, func = parts.map(&.not_nil!)
        if LibVmmapi.vm_unassign_pptdev(ctx, bus, slot, func) != 0
          raise Error.from_errno("vm_unassign_pptdev", Errno.value, "#{@name} #{address}")
        end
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
