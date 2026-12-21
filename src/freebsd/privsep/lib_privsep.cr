# Raw bindings used by `FreeBSD::Privsep` that Crystal's `LibC` lacks:
# SCM_RIGHTS fd passing flags, `procctl(2)` tracing control, `setrlimit(2)`,
# and the memory-hygiene calls behind `Privsep::Secret`.
{% if flag?(:freebsd) || flag?(:dragonfly) %}
  lib LibPrivsep
    SCM_RIGHTS       =       0x01
    MSG_EOR          = 0x00000008
    MSG_TRUNC        = 0x00000010
    MSG_CTRUNC       = 0x00000020
    MSG_NOSIGNAL     = 0x00020000
    MSG_CMSG_CLOEXEC = 0x00040000

    F_DUPFD_CLOEXEC = 17

    # getsockopt(2) level/name for the credentials of a Unix socket's peer.
    SOL_LOCAL      = 0
    LOCAL_PEERCRED = 1

    # idtype_t P_PID
    P_PID                  = 0
    PROC_TRACE_CTL         = 7
    PROC_TRACE_STATUS      = 8
    PROC_TRACE_CTL_ENABLE  = 1
    PROC_TRACE_CTL_DISABLE = 2

    RLIMIT_CORE = 4

    MADV_NOCORE  = 8
    INHERIT_NONE = 2

    # `getrlimit`, `LibC::Rlimit` and `munmap` come from Crystal's `LibC`
    # (redeclaring a C symbol with another signature is a compile error).
    fun procctl(idtype : Int32, id : Int64, cmd : Int32, data : Void*) : Int32
    fun setrlimit(resource : Int32, rlp : LibC::Rlimit*) : Int32
    fun mlock(addr : Void*, len : LibC::SizeT) : Int32
    fun munlock(addr : Void*, len : LibC::SizeT) : Int32
    fun minherit(addr : Void*, len : LibC::SizeT, inherit : Int32) : Int32
    fun explicit_bzero(buf : Void*, len : LibC::SizeT) : Void
    # bind/connect relative to a directory descriptor: no path is walked, no
    # symlink followed (`FreeBSD::Privsep::Daemon`).
    fun bindat(fd : Int32, s : Int32, addr : Void*, addrlen : UInt32) : Int32
    fun connectat(fd : Int32, s : Int32, addr : Void*, addrlen : UInt32) : Int32
    fun geteuid : LibC::UidT
    # Respawn (re-exec) and daemonize support.
    fun closefrom(lowfd : Int32) : Void
    fun setsid : LibC::PidT
    fun sigprocmask(how : Int32, set : LibC::SigsetT*, oset : LibC::SigsetT*) : Int32
    SIG_SETMASK = 3
  end
{% end %}
