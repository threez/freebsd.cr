{% if flag?(:freebsd) %}
  # procctl(2) (<sys/procctl.h>). The structs carry the kernel's padding
  # (`pad0`), so their sizes match the C ones.
  lib LibProcctl
    P_PID  = 0
    P_PGID = 2

    PROC_SPROTECT            =  1
    PROC_REAP_ACQUIRE        =  2
    PROC_REAP_RELEASE        =  3
    PROC_REAP_STATUS         =  4
    PROC_REAP_GETPIDS        =  5
    PROC_REAP_KILL           =  6
    PROC_TRACE_CTL           =  7
    PROC_TRACE_STATUS        =  8
    PROC_TRAPCAP_CTL         =  9
    PROC_TRAPCAP_STATUS      = 10
    PROC_PDEATHSIG_CTL       = 11
    PROC_PDEATHSIG_STATUS    = 12
    PROC_ASLR_CTL            = 13
    PROC_ASLR_STATUS         = 14
    PROC_PROTMAX_CTL         = 15
    PROC_PROTMAX_STATUS      = 16
    PROC_STACKGAP_CTL        = 17
    PROC_STACKGAP_STATUS     = 18
    PROC_NO_NEW_PRIVS_CTL    = 19
    PROC_NO_NEW_PRIVS_STATUS = 20
    PROC_WXMAP_CTL           = 21
    PROC_WXMAP_STATUS        = 22
    PROC_LOGSIGEXIT_CTL      = 23
    PROC_LOGSIGEXIT_STATUS   = 24

    REAPER_STATUS_OWNED    = 0x1_u32
    REAPER_STATUS_REALINIT = 0x2_u32

    REAPER_PIDINFO_VALID   = 0x01_u32
    REAPER_PIDINFO_CHILD   = 0x02_u32
    REAPER_PIDINFO_REAPER  = 0x04_u32
    REAPER_PIDINFO_ZOMBIE  = 0x08_u32
    REAPER_PIDINFO_STOPPED = 0x10_u32
    REAPER_PIDINFO_EXITING = 0x20_u32

    REAPER_KILL_CHILDREN = 0x1_u32
    REAPER_KILL_SUBTREE  = 0x2_u32

    struct ReaperStatus
      rs_flags : UInt32
      rs_children : UInt32
      rs_descendants : UInt32
      rs_reaper : Int32
      rs_pid : Int32
      rs_pad0 : UInt32[15]
    end

    struct ReaperPidInfo
      pi_pid : Int32
      pi_subtree : Int32
      pi_flags : UInt32
      pi_pad0 : UInt32[15]
    end

    struct ReaperPids
      rp_count : UInt32
      rp_pad0 : UInt32[15]
      rp_pids : ReaperPidInfo*
    end

    struct ReaperKill
      rk_sig : Int32
      rk_flags : UInt32
      rk_subtree : Int32
      rk_killed : UInt32
      rk_fpid : Int32
      rk_pad0 : UInt32[15]
    end

    # idtype_t is an int enum, id_t is int64_t. The declaration matches
    # `LibPrivsep.procctl` (identical signatures may coexist).
    fun procctl(idtype : Int32, id : Int64, cmd : Int32, data : Void*) : Int32
  end
{% end %}
