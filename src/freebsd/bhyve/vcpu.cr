module FreeBSD::Bhyve
  # A vCPU register (`enum vm_reg_name` of <machine/vmm.h>, amd64), as
  # bhyvectl(8) reads and writes them (`--get-rip`, `--set-rax`, …).
  enum Register
    Rax
    Rbx
    Rcx
    Rdx
    Rsi
    Rdi
    Rbp
    R8
    R9
    R10
    R11
    R12
    R13
    R14
    R15
    Cr0
    Cr3
    Cr4
    Dr7
    Rsp
    Rip
    Rflags
    Es
    Cs
    Ss
    Ds
    Fs
    Gs
    Ldtr
    Tr
    Idtr
    Gdtr
    Efer
    Cr2
    Pdpte0
    Pdpte1
    Pdpte2
    Pdpte3
    IntrShadow
    Dr0
    Dr1
    Dr2
    Dr3
    Dr6
    EntryInstLength
    FsBase
    GsBase
    KgsBase
    Tpr

    # The segment and descriptor table registers, which also have a
    # `Descriptor` (`Vcpu#descriptor`).
    def segment? : Bool
      Es <= self <= Gdtr
    end
  end

  # A vCPU feature of the hypervisor (`enum vm_cap_type`), as bhyvectl
  # `--getcap` / `--setcap` show them. Not every CPU offers every one.
  enum Capability
    HaltExit
    MtrapExit
    PauseExit
    UnrestrictedGuest
    EnableInvpcid
    BptExit
    Rdpid
    Rdtscp
    IpiExit
    MaskHwintr
    RflagsTf

    # The kernel's name (`"hlt_exit"`, `"unrestricted_guest"`, …).
    def kernel_name : String
      {% if flag?(:freebsd) %}
        name = LibVmmapi.vm_capability_type2name(value)
        return String.new(name) unless name.null?
      {% end %}
      to_s.underscore
    end
  end

  # A segment descriptor in a vCPU (`bhyvectl --get-desc-cs`): base, limit
  # and the access rights in VMCS layout.
  record Descriptor, base : UInt64, limit : UInt32, access : UInt32 do
    # Access rights bit 16: the segment is unusable.
    def unusable? : Bool
      access.bit(16) == 1
    end
  end

  # One vCPU of a `VM` (`VM#vcpu`): its registers, segment descriptors,
  # capabilities and state, like bhyvectl `--cpu=N`.
  #
  # Reading registers of a running vCPU gives a snapshot; writes are meant
  # for stopped or suspended vCPUs (`#suspend`) and debuggers.
  #
  # ```
  # cpu = vm.vcpu(0)
  # cpu[:rip] # => 0xfff0
  # cpu[:rax] = 42
  # cpu.descriptor(:cs) # => Descriptor(base: 0xffff0000, limit: 0xffff, access: 0x9b)
  # cpu.capabilities    # => {HaltExit => true, PauseExit => false, …}
  # cpu.stats           # bhyvectl --get-stats
  # ```
  class Vcpu
    getter vm : VM
    getter id : Int32

    # :nodoc:
    def initialize(@vm : VM, @id : Int32)
    end

    # A register's value.
    def [](register : Register) : UInt64
      value = 0_u64
      handle("vm_get_register") { |cpu| LibVmmapi.vm_get_register(cpu, register.value, pointerof(value)) }
      value
    end

    # Sets a register.
    def []=(register : Register, value : Int) : Int
      handle("vm_set_register") { |cpu| LibVmmapi.vm_set_register(cpu, register.value, value.to_u64!) }
      value
    end

    # The register, or nil when this CPU's hypervisor does not offer it
    # (AMD SVM has no PDPTEs or entry instruction length, for one).
    def []?(register : Register) : UInt64?
      self[register]
    rescue InvalidError
      nil
    end

    # Every register this CPU offers (bhyvectl `--get-all`).
    def registers : Hash(Register, UInt64)
      result = {} of Register => UInt64
      Register.each do |register|
        if value = self[register]?
          result[register] = value
        end
      end
      result
    end

    # The descriptor of a segment or descriptor table register.
    def descriptor(register : Register) : Descriptor
      check_segment(register)
      base = 0_u64
      limit = access = 0_u32
      handle("vm_get_desc") { |cpu| LibVmmapi.vm_get_desc(cpu, register.value, pointerof(base), pointerof(limit), pointerof(access)) }
      Descriptor.new(base, limit, access)
    end

    # Sets the descriptor of a segment or descriptor table register.
    def set_descriptor(register : Register, descriptor : Descriptor) : Descriptor
      check_segment(register)
      handle("vm_set_desc") do |cpu|
        LibVmmapi.vm_set_desc(cpu, register.value, descriptor.base, descriptor.limit, descriptor.access)
      end
      descriptor
    end

    private def check_segment(register : Register) : Nil
      raise InvalidError.new("vcpu", "#{register} has no descriptor") unless register.segment?
    end

    # Whether a capability is on. Raises `NotFoundError` when the CPU does
    # not offer it.
    def capability(cap : Capability) : Bool
      value = 0
      handle("vm_get_capability") { |cpu| LibVmmapi.vm_get_capability(cpu, cap.value, pointerof(value)) }
      value != 0
    end

    # The capability, or nil when the CPU does not offer it.
    def capability?(cap : Capability) : Bool?
      capability(cap)
    rescue NotFoundError | InvalidError
      nil
    end

    # Turns a capability on or off.
    def set_capability(cap : Capability, on : Bool) : Bool
      handle("vm_set_capability") { |cpu| LibVmmapi.vm_set_capability(cpu, cap.value, on ? 1 : 0) }
      on
    end

    # The capabilities this CPU offers, and whether each is on (bhyvectl
    # `--getcap`).
    def capabilities : Hash(Capability, Bool)
      result = {} of Capability => Bool
      Capability.each do |cap|
        if (on = capability?(cap)) != nil
          result[cap] = !!on
        end
      end
      result
    end

    # True when the local APIC is in x2APIC mode.
    def x2apic? : Bool
      state = 0
      handle("vm_get_x2apic_state") { |cpu| LibVmmapi.vm_get_x2apic_state(cpu, pointerof(state)) }
      state == 1
    end

    # Switches the local APIC between xAPIC and x2APIC mode.
    def x2apic=(on : Bool) : Bool
      handle("vm_set_x2apic_state") { |cpu| LibVmmapi.vm_set_x2apic_state(cpu, on ? 1 : 0) }
      on
    end

    # Injects a non-maskable interrupt (a guest kernel debugger or crash
    # dump trigger, like `bhyvectl --inject-nmi`).
    def inject_nmi : Nil
      handle("vm_inject_nmi") { |cpu| LibVmmapi.vm_inject_nmi(cpu) }
    end

    # Stops this vCPU for a debugger (it shows in `VM#debug_cpus`).
    def suspend : Nil
      handle("vm_suspend_cpu") { |cpu| LibVmmapi.vm_suspend_cpu(cpu) }
    end

    # Lets a vCPU stopped with `#suspend` run again.
    def resume : Nil
      handle("vm_resume_cpu") { |cpu| LibVmmapi.vm_resume_cpu(cpu) }
    end

    # The kernel's counters for this vCPU (`bhyvectl --get-stats`).
    def stats : Hash(String, UInt64)
      vm.stats(@id)
    end

    def inspect(io : IO) : Nil
      io << "#<FreeBSD::Bhyve::Vcpu " << @vm.name << ':' << @id << '>'
    end

    # Opens the libvmmapi vCPU handle for one call (it points into the VM's
    # context, so it must not outlive the `VM`).
    private def handle(op : String, & : LibVmmapi::Vcpu -> LibC::Int) : Nil
      {% if flag?(:freebsd) %}
        cpu = LibVmmapi.vm_vcpu_open(@vm.ctx, @id)
        raise Error.from_errno("vm_vcpu_open", Errno.value, "#{@vm.name} vcpu #{@id}") if cpu.null?
        begin
          raise Error.from_errno(op, Errno.value, "#{@vm.name} vcpu #{@id}") if yield(cpu) != 0
        ensure
          LibVmmapi.vm_vcpu_close(cpu)
        end
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end
  end
end
