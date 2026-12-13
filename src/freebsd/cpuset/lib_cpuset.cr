# The cpuset(2) system calls (libc). Masks are bit sets of up to
# CPU_MAXSIZE (1024) CPUs and DOMAINSET_MAXSIZE (256) memory domains.

{% if flag?(:freebsd) %}
  lib LibCpuset
    CPU_LEVEL_ROOT   = 1
    CPU_LEVEL_CPUSET = 2
    CPU_LEVEL_WHICH  = 3

    CPU_WHICH_TID         = 1
    CPU_WHICH_PID         = 2
    CPU_WHICH_CPUSET      = 3
    CPU_WHICH_IRQ         = 4
    CPU_WHICH_JAIL        = 5
    CPU_WHICH_DOMAIN      = 6
    CPU_WHICH_INTRHANDLER = 7
    CPU_WHICH_ITHREAD     = 8
    CPU_WHICH_TIDPID      = 9

    CPU_MAXSIZE       = 1024
    DOMAINSET_MAXSIZE =  256

    fun cpuset(setid : Int32*) : Int32
    fun cpuset_setid(which : Int32, id : Int64, setid : Int32) : Int32
    fun cpuset_getid(level : Int32, which : Int32, id : Int64, setid : Int32*) : Int32
    # cpuset_getaffinity is bound by Crystal's LibC (without a return
    # value); see `Cpuset.get_affinity`.
    fun cpuset_setaffinity(level : Int32, which : Int32, id : Int64, size : LibC::SizeT, mask : UInt64*) : Int32
    fun cpuset_getdomain(level : Int32, which : Int32, id : Int64, size : LibC::SizeT, mask : UInt64*, policy : Int32*) : Int32
    fun cpuset_setdomain(level : Int32, which : Int32, id : Int64, size : LibC::SizeT, mask : UInt64*, policy : Int32) : Int32
  end
{% end %}
