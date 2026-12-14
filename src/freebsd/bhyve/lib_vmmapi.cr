# libvmmapi(3) (<vmmapi.h>, FreeBSD 15.1): the VM kernel object side of
# bhyve. Device emulation lives in bhyve(8), which `Bhyve.create` runs.
{% if flag?(:freebsd) %}
  @[Link("vmmapi")]
  lib LibVmmapi
    type Vmctx = Void*
    type Vcpu = Void*

    VMMAPI_OPEN_CREATE = 0x01
    CPUSET_BYTES       =  128 # sizeof(cpuset_t), CPU_SETSIZE 1024

    struct Cpuset
      bits : UInt64[16]
    end

    struct Timeval
      tv_sec : LibC::TimeT
      tv_usec : LibC::SusecondsT
    end

    fun vm_create(name : LibC::Char*) : LibC::Int
    fun vm_open(name : LibC::Char*) : Vmctx
    fun vm_close(ctx : Vmctx) : Void
    fun vm_destroy(ctx : Vmctx) : Void
    fun vm_get_name(ctx : Vmctx) : LibC::Char*
    fun vm_suspend(ctx : Vmctx, how : LibC::Int) : LibC::Int
    fun vm_reinit(ctx : Vmctx) : LibC::Int
    fun vm_vcpu_open(ctx : Vmctx, vcpuid : LibC::Int) : Vcpu
    fun vm_vcpu_close(vcpu : Vcpu) : Void
    fun vm_get_stats(vcpu : Vcpu, ret_tv : Timeval*, ret_entries : LibC::Int*) : UInt64*
    fun vm_get_stat_desc(ctx : Vmctx, index : LibC::Int) : LibC::Char*
    fun vm_get_topology(ctx : Vmctx, sockets : UInt16*, cores : UInt16*, threads : UInt16*, maxcpus : UInt16*) : LibC::Int
    fun vm_active_cpus(ctx : Vmctx, cpus : Cpuset*) : LibC::Int
    fun vm_suspended_cpus(ctx : Vmctx, cpus : Cpuset*) : LibC::Int
    fun vm_get_memseg(ctx : Vmctx, ident : LibC::Int, lenp : LibC::SizeT*, name : LibC::Char*, namesiz : LibC::SizeT) : LibC::Int
    fun vm_rtc_gettime(ctx : Vmctx, secs : LibC::TimeT*) : LibC::Int
    fun vm_rtc_settime(ctx : Vmctx, secs : LibC::TimeT) : LibC::Int
    fun vm_rtc_read(ctx : Vmctx, offset : LibC::Int, value : UInt8*) : LibC::Int
    fun vm_rtc_write(ctx : Vmctx, offset : LibC::Int, value : UInt8) : LibC::Int

    # vCPU state (<machine/vmm.h> enum vm_reg_name, vm_cap_type, x2apic_state)
    fun vm_get_register(vcpu : Vcpu, reg : LibC::Int, value : UInt64*) : LibC::Int
    fun vm_set_register(vcpu : Vcpu, reg : LibC::Int, value : UInt64) : LibC::Int
    fun vm_get_desc(vcpu : Vcpu, reg : LibC::Int, base : UInt64*, limit : UInt32*, access : UInt32*) : LibC::Int
    fun vm_set_desc(vcpu : Vcpu, reg : LibC::Int, base : UInt64, limit : UInt32, access : UInt32) : LibC::Int
    fun vm_get_capability(vcpu : Vcpu, cap : LibC::Int, value : LibC::Int*) : LibC::Int
    fun vm_set_capability(vcpu : Vcpu, cap : LibC::Int, value : LibC::Int) : LibC::Int
    fun vm_capability_type2name(type : LibC::Int) : LibC::Char*
    fun vm_get_x2apic_state(vcpu : Vcpu, state : LibC::Int*) : LibC::Int
    fun vm_set_x2apic_state(vcpu : Vcpu, state : LibC::Int) : LibC::Int
    fun vm_inject_nmi(vcpu : Vcpu) : LibC::Int
    fun vm_suspend_cpu(vcpu : Vcpu) : LibC::Int
    fun vm_resume_cpu(vcpu : Vcpu) : LibC::Int
    fun vm_suspend_all_cpus(ctx : Vmctx) : LibC::Int
    fun vm_resume_all_cpus(ctx : Vmctx) : LibC::Int
    fun vm_debug_cpus(ctx : Vmctx, cpus : Cpuset*) : LibC::Int

    # guest memory
    VM_MMAP_NONE = 0
    fun vm_setup_memory(ctx : Vmctx, len : LibC::SizeT, style : LibC::Int) : LibC::Int
    fun vm_mmap_getnext(ctx : Vmctx, gpa : UInt64*, segid : LibC::Int*, segoff : Int64*,
                        len : LibC::SizeT*, prot : LibC::Int*, flags : LibC::Int*) : LibC::Int
    fun vm_get_device_fd(ctx : Vmctx) : LibC::Int
    fun vm_get_memflags(ctx : Vmctx) : LibC::Int

    fun vm_unassign_pptdev(ctx : Vmctx, bus : LibC::Int, slot : LibC::Int, func : LibC::Int) : LibC::Int
  end
{% else %}
  lib LibVmmapi
    type Vmctx = Void*
    type Vcpu = Void*
  end
{% end %}
