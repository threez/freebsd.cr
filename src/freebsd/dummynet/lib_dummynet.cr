{% if flag?(:freebsd) %}
  # dummynet's socket option interface (<netinet/ip_dummynet.h>,
  # `IP_DUMMYNET3` on a raw IPv4 socket, as dnctl(8) and ipfw(8) use it).
  lib LibDummynet
    IP_DUMMYNET3 = 49

    DN_API_VERSION = 12500000
    DN_MAX_ID      =  0x10000

    # struct dn_id types.
    DN_LINK       =    1_u8
    DN_FS         =    2_u8
    DN_SCH        =    3_u8
    DN_PROFILE    =    7_u8
    DN_FLOW       =    8_u8
    DN_TEXT       =    9_u8
    DN_CMD_CONFIG = 0x80_u8
    DN_CMD_DELETE = 0x81_u8
    DN_CMD_GET    = 0x82_u8
    DN_CMD_FLUSH  = 0x83_u8
    DN_AQM_PARAMS = 0x89_u8
    DN_SCH_PARAMS = 0x8a_u8

    DN_SCHED_WF2QP = 2_u8

    # User flags.
    DN_HAVE_MASK     = 0x0001_u32
    DN_NOERROR       = 0x0002_u32
    DN_QSIZE_BYTES   = 0x0008_u32
    DN_HAS_PROFILE   = 0x0010_u32
    DN_IS_RED        = 0x0020_u32
    DN_IS_GENTLE_RED = 0x0040_u32
    DN_IS_ECN        = 0x0080_u32
    DN_IS_AQM        = 0x0100_u32
    DN_PIPE_CMD      = 0x1000_u32

    SCALE_RED         = 16
    DN_MAX_EXTRA_PARM = 10

    struct DnId
      len : UInt16
      type : UInt8
      subtype : UInt8
      id : UInt32
    end

    struct IpfwFlowId
      dst_ip : UInt32
      src_ip : UInt32
      dst_port : UInt16
      src_port : UInt16
      fib : UInt8
      proto : UInt8
      flags : UInt8
      addr_type : UInt8
      dst_ip6 : UInt8[16]
      src_ip6 : UInt8[16]
      flow_id6 : UInt32
      extra : UInt32
    end

    struct DnLink
      oid : DnId
      link_nr : Int32
      bandwidth : UInt32
      delay : Int32
      burst : UInt64
    end

    struct DnFs
      oid : DnId
      fs_nr : UInt32
      flags : UInt32
      qsize : Int32
      pl_state : Int32
      buckets : UInt32
      flow_mask : IpfwFlowId
      sched_nr : UInt32
      par : Int32[4]
      w_q : Int32
      max_th : Int32
      min_th : Int32
      max_p : Int32
      plr : Int32[4]
    end

    struct DnFlow
      oid : DnId
      fid : IpfwFlowId
      tot_pkts : UInt64
      tot_bytes : UInt64
      length : UInt32
      len_bytes : UInt32
      drops : UInt32
    end

    struct DnSch
      oid : DnId
      sched_nr : UInt32
      buckets : UInt32
      flags : UInt32
      name : UInt8[16]
      sched_mask : IpfwFlowId
    end

    struct DnExtraParms
      oid : DnId
      name : UInt8[16]
      nr : UInt32
      par : Int64[DN_MAX_EXTRA_PARM]
    end
  end
{% end %}
