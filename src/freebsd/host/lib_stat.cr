{% if flag?(:freebsd) %}
  # libdevstat(3), libmemstat(3) and kvm_getswapinfo(3) (<devstat.h>,
  # <memstat.h>, <kvm.h>).
  @[Link("devstat")]
  @[Link("memstat")]
  @[Link("kvm")]
  lib LibHostStat
    DEVSTAT_NAME_LEN = 16
    ALLOCATOR_UMA    =  2

    struct Bintime
      sec : Int64
      frac : UInt64
    end

    # struct devstat (<sys/devicestat.h>), 288 bytes on LP64.
    struct Devstat
      sequence0 : UInt32
      allocated : Int32
      start_count : UInt32
      end_count : UInt32
      busy_from : Bintime
      dev_links : Void* # STAILQ_ENTRY
      device_number : UInt32
      device_name : LibC::Char[DEVSTAT_NAME_LEN]
      unit_number : Int32
      bytes : UInt64[4]
      operations : UInt64[4]
      duration : Bintime[4]
      busy_time : Bintime
      creation_time : Bintime
      block_size : UInt32
      tag_types : UInt64[3]
      flags : Int32
      device_type : Int32
      priority : Int32
      id : Void*
      sequence1 : UInt32
    end

    # struct devinfo
    struct Devinfo
      devices : Devstat*
      mem_ptr : UInt8*
      generation : LibC::Long
      numdevs : Int32
    end

    # struct statinfo ends in a `long double`, which Crystal has no type
    # for: the buffer is allocated at its full size (80 bytes) and only
    # the fields before it are used.
    struct Statinfo
      cp_time : LibC::Long[5]
      tk_nin : LibC::Long
      tk_nout : LibC::Long
      dinfo : Devinfo*
      snap_time : UInt8[32] # long double (16 bytes), 16-byte aligned
    end

    struct KvmSwap
      devname : LibC::Char[32]
      used : UInt32
      total : UInt32
      flags : Int32
      reserved1 : UInt32
      reserved2 : UInt32
    end

    fun devstat_getdevs(kd : Void*, stats : Statinfo*) : LibC::Int
    fun devstat_getversion(kd : Void*) : LibC::Int
    fun devstat_checkversion(kd : Void*) : LibC::Int
    $devstat_errbuf : LibC::Char[2048]

    fun memstat_mtl_alloc : Void*
    fun memstat_mtl_free(list : Void*) : Void
    fun memstat_mtl_geterror(list : Void*) : LibC::Int
    fun memstat_mtl_first(list : Void*) : Void*
    fun memstat_mtl_next(mtp : Void*) : Void*
    fun memstat_strerror(error : LibC::Int) : LibC::Char*
    fun memstat_sysctl_uma(list : Void*, flags : LibC::Int) : LibC::Int
    fun memstat_get_name(mtp : Void*) : LibC::Char*
    fun memstat_get_allocator(mtp : Void*) : LibC::Int
    fun memstat_get_countlimit(mtp : Void*) : UInt64
    fun memstat_get_byteslimit(mtp : Void*) : UInt64
    fun memstat_get_size(mtp : Void*) : UInt64
    fun memstat_get_numallocs(mtp : Void*) : UInt64
    fun memstat_get_numfrees(mtp : Void*) : UInt64
    fun memstat_get_bytes(mtp : Void*) : UInt64
    fun memstat_get_count(mtp : Void*) : UInt64
    fun memstat_get_free(mtp : Void*) : UInt64
    fun memstat_get_failures(mtp : Void*) : UInt64
    fun memstat_get_sleeps(mtp : Void*) : UInt64
    fun memstat_get_xdomain(mtp : Void*) : UInt64

    fun devname_r(dev : UInt64, type : UInt32, buf : LibC::Char*, len : LibC::Int) : LibC::Char*
    fun kvm_getswapinfo(kd : Void*, swap : KvmSwap*, maxswap : LibC::Int, flags : LibC::Int) : LibC::Int
  end
{% end %}
