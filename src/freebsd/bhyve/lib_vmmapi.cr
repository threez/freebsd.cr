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
  end
{% else %}
  lib LibVmmapi
    type Vmctx = Void*
  end
{% end %}
