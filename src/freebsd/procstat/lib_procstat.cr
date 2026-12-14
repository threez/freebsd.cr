# libprocstat(3) and the kern.proc sysctls (FreeBSD 15.1, amd64/arm64
# LP64: <libprocstat.h>, <sys/user.h>). kinfo_proc and kinfo_vmentry are
# read as bytes at the offsets below; spec/procstat/layout_spec.cr checks
# every offset and struct against the headers.
{% if flag?(:freebsd) %}
  @[Link("procstat")]
  lib LibProcstat
    type Procstat = Void*

    struct Filestat
      type : Int32
      flags : Int32
      fflags : Int32
      uflags : Int32
      fd : Int32
      ref_count : Int32
      offset : Int64
      typedep : Void*
      path : UInt8*
      next : Filestat*
      cap_rights : UInt64[2]
    end

    struct FilestatList
      first : Filestat*
      last : Filestat**
    end

    struct Sockstat
      so_addr : UInt64
      so_pcb : UInt64
      unp_conn : UInt64
      dom_family : Int32
      proto : Int32
      so_rcv_sb_state : Int32
      so_snd_sb_state : Int32
      sa_local : UInt8[128]
      sa_peer : UInt8[128]
      type : Int32
      dname : UInt8[32]
      sendq : UInt32
      recvq : UInt32
    end

    struct Vnstat
      fileid : UInt64
      size : UInt64
      dev : UInt64
      fsid : UInt64
      mntdir : UInt8*
      type : Int32
      mode : UInt16
      devname : UInt8[256]
    end

    struct Ptsstat
      dev : UInt64
      devname : UInt8[256]
    end

    struct Pipestat
      buffer_cnt : LibC::SizeT
      addr : UInt64
      peer : UInt64
    end

    struct Rlimit
      cur : UInt64
      max : UInt64
    end

    fun procstat_open_sysctl : Procstat
    fun procstat_close(ps : Procstat) : Void
    fun procstat_getfiles(ps : Procstat, kp : Void*, mmapped : Int32) : FilestatList*
    fun procstat_freefiles(ps : Procstat, head : FilestatList*) : Void
    fun procstat_get_socket_info(ps : Procstat, fst : Filestat*, sock : Sockstat*, errbuf : UInt8*) : Int32
    fun procstat_get_vnode_info(ps : Procstat, fst : Filestat*, vn : Vnstat*, errbuf : UInt8*) : Int32
    fun procstat_get_pts_info(ps : Procstat, fst : Filestat*, pts : Ptsstat*, errbuf : UInt8*) : Int32
    fun procstat_get_pipe_info(ps : Procstat, fst : Filestat*, pipe : Pipestat*, errbuf : UInt8*) : Int32
    fun procstat_getvmmap(ps : Procstat, kp : Void*, count : UInt32*) : UInt8*
    fun procstat_freevmmap(ps : Procstat, vmmap : UInt8*) : Void
    fun procstat_getargv(ps : Procstat, kp : Void*, nchr : LibC::SizeT) : UInt8**
    fun procstat_freeargv(ps : Procstat) : Void
    fun procstat_getenvv(ps : Procstat, kp : Void*, nchr : LibC::SizeT) : UInt8**
    fun procstat_freeenvv(ps : Procstat) : Void
    fun procstat_getrlimit(ps : Procstat, kp : Void*, which : Int32, rlimit : Rlimit*) : Int32
    fun procstat_getrlimitusage(ps : Procstat, kp : Void*, count : UInt32*) : UInt64*
    fun procstat_freerlimitusage(ps : Procstat, usage : UInt64*) : Void
    fun procstat_getpathname(ps : Procstat, kp : Void*, path : UInt8*, maxlen : LibC::SizeT) : Int32
    fun procstat_getumask(ps : Procstat, kp : Void*, umask : UInt16*) : Int32
    fun procstat_getosrel(ps : Procstat, kp : Void*, osrel : Int32*) : Int32
    fun procstat_getgroups(ps : Procstat, kp : Void*, count : UInt32*) : UInt32*
    fun procstat_freegroups(ps : Procstat, groups : UInt32*) : Void

    fun sysctl(name : Int32*, namelen : UInt32, oldp : Void*, oldlenp : LibC::SizeT*, newp : Void*, newlen : LibC::SizeT) : Int32
    fun devname(dev : UInt64, type : UInt16) : UInt8*
    fun getpagesize : Int32
  end
{% end %}

module FreeBSD::Procstat
  # :nodoc:
  # Offsets into struct kinfo_proc (<sys/user.h>).
  module KP
    SIZE        = 1088
    STRUCTSIZE  =    0
    WCHAN       =   64
    PID         =   72
    PPID        =   76
    PGID        =   80
    TPGID       =   84
    SID         =   88
    UID         =  168
    RUID        =  172
    SVUID       =  176
    RGID        =  180
    SVGID       =  184
    NGROUPS     =  188
    GROUPS      =  192
    VSIZE       =  256 # ki_size
    RSSIZE      =  264
    TSIZE       =  280
    DSIZE       =  288
    SSIZE       =  296
    PCTCPU      =  308
    RUNTIME     =  328
    START       =  336
    CHILDTIME   =  352
    FLAG        =  368
    STAT        =  388
    NICE        =  389
    TDNAME      =  394
    WMESG       =  411
    LOGIN       =  420
    COMM        =  447
    EMUL        =  467
    MORETDNAME  =  502
    TDEV        =  560
    ONCPU       =  568
    LASTCPU     =  572
    FIBNUM      =  584
    JID         =  592
    NUMTHREADS  =  596
    TID         =  600
    PRI         =  604 # struct priority: class, level, native, user
    RUSAGE      =  608
    RUSAGE_CH   =  752
    COMMLEN     =   19
    WMESGLEN    =    8
    LOGNAMELEN  =   17
    TDNAMLEN    =   16
    MAXCOMLEN   =   19
    EMULNAMELEN =   16
    NGROUPS_MAX =   16
    RUSAGE_SIZE =  144
  end

  # :nodoc:
  # Offsets into struct kinfo_vmentry.
  module KVE
    SIZE             = 1160
    TYPE             =    4
    START            =    8
    END              =   16
    OFFSET           =   24
    VN_FILEID        =   32
    FLAGS            =   44
    RESIDENT         =   48
    PRIVATE_RESIDENT =   52
    PROTECTION       =   56
    REF_COUNT        =   60
    SHADOW_COUNT     =   64
    VN_TYPE          =   68
    VN_SIZE          =   72
    VN_MODE          =   84
    PATH             =  136
  end

  # :nodoc:
  # sysctl(3) names.
  module Sysctl
    CTL_KERN       =  1
    KERN_PROC      = 14
    KERN_PROC_ALL  =  0
    KERN_PROC_PID  =  1
    KERN_PROC_PGRP =  2
    KERN_PROC_UID  =  5
    KERN_PROC_RUID =  6
    KERN_PROC_PROC =  8
    KERN_PROC_RGID = 10
    KERN_PROC_GID  = 11
    INC_THREAD     = 16
  end

  # :nodoc:
  # Reads fixed-layout kernel records.
  struct Record
    getter bytes : Bytes

    def initialize(@bytes : Bytes)
    end

    def i32(offset : Int) : Int32
      IO::ByteFormat::SystemEndian.decode(Int32, @bytes[offset, 4])
    end

    def u32(offset : Int) : UInt32
      IO::ByteFormat::SystemEndian.decode(UInt32, @bytes[offset, 4])
    end

    def i64(offset : Int) : Int64
      IO::ByteFormat::SystemEndian.decode(Int64, @bytes[offset, 8])
    end

    def u64(offset : Int) : UInt64
      IO::ByteFormat::SystemEndian.decode(UInt64, @bytes[offset, 8])
    end

    def u8(offset : Int) : UInt8
      @bytes[offset]
    end

    # A NUL-terminated string of at most `size` bytes.
    def string(offset : Int, size : Int) : String
      slice = @bytes[offset, size]
      length = slice.index(0_u8) || size
      String.new(slice[0, length])
    end

    def timeval(offset : Int) : Time::Span
      Time::Span.new(seconds: i64(offset), nanoseconds: i64(offset + 8).to_i32 * 1000)
    end
  end
end
