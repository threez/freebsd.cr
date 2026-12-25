# Kernel interface of pf: the `/dev/pf` ioctls, their argument structs and
# constants, mirrored from <net/pfvar.h> and <netpfil/pf/pf.h> of FreeBSD
# 15.1. Only structs that have been stable for many releases are mirrored;
# `spec/pf/layout_spec.cr` compiles a C program against the system headers
# and checks every size, offset and ioctl number below.
lib LibPF
  MAXPATHLEN          = 1024
  IFNAMSIZ            =   16
  PF_TABLE_NAME_SIZE  =   32
  PF_ANCHOR_NAME_SIZE =   64
  PF_RULE_LABEL_SIZE  =   64
  PF_TAG_NAME_SIZE    =   64
  PF_RULE_MAX_LABELS  =    5
  PFTM_MAX            =   25

  struct PfiocNv
    data : Void*
    len : LibC::SizeT
    size : LibC::SizeT
  end

  struct PfAddrWrap
    v : UInt8[32] # addr+mask, ifname or tblname
    p : UInt64    # kernel pointer / dyncnt / tblcnt
    type : UInt8
    iflags : UInt8
  end

  struct PfRuleAddr
    addr : PfAddrWrap
    port : UInt16[2]
    neg : UInt8
    port_op : UInt8
  end

  struct PfiocSrcNodeKill
    af : UInt8
    src : PfRuleAddr
    dst : PfRuleAddr
    killed : UInt32
  end

  struct PfPooladdr
    addr : PfAddrWrap
    entries : Void*[2]
    ifname : UInt8[16]
    kif : Void*
  end

  struct PfiocPooladdr
    action : UInt32
    ticket : UInt32
    nr : UInt32
    r_num : UInt32
    r_action : UInt8
    r_last : UInt8
    af : UInt8
    anchor : UInt8[1024]
    addr : PfPooladdr
  end

  # struct pfioc_rule; only the header and pf_rule.action (offset 904) are
  # used, by DIOCGETRULES to pick the rule set.
  struct PfiocRule
    action : UInt32
    ticket : UInt32
    pool_ticket : UInt32
    nr : UInt32
    anchor : UInt8[1024]
    anchor_call : UInt8[1024]
    rule_head : UInt8[904]
    rule_action : UInt8
    rule_tail : UInt8[71]
  end

  struct PfiocRuleset
    nr : UInt32
    path : UInt8[1024]
    name : UInt8[64]
  end

  struct PfiocTransE
    rs_num : Int32
    anchor : UInt8[1024]
    ticket : UInt32
  end

  struct PfiocTrans
    size : Int32
    esize : Int32
    array : PfiocTransE*
  end

  struct PfrTable
    anchor : UInt8[1024]
    name : UInt8[32]
    flags : UInt32
    fback : UInt8
  end

  struct PfrAddr
    addr : UInt8[16]
    af : UInt8
    net : UInt8
    neg : UInt8
    fback : UInt8
  end

  struct PfrAstats
    addr : PfrAddr
    packets : UInt64[4] # [in, out][block, pass]
    bytes : UInt64[4]
    tzero : Int64
  end

  struct PfrTstats
    table : PfrTable
    packets : UInt64[6] # [in, out][block, pass, xpass]
    bytes : UInt64[6]
    match : UInt64
    nomatch : UInt64
    tzero : Int64
    cnt : Int32
    refcnt : Int32[2] # [rules, anchors]
  end

  struct PfiocTable
    table : PfrTable
    buffer : Void*
    esize : Int32
    size : Int32
    size2 : Int32
    nadd : Int32
    ndel : Int32
    nchange : Int32
    flags : Int32
    ticket : UInt32
  end

  struct PfiocTm
    timeout : Int32
    seconds : Int32
  end

  struct PfiocLimit
    index : Int32
    limit : UInt32
  end

  struct PfiocIf
    ifname : UInt8[16]
  end

  struct PfiocIface
    name : UInt8[16]
    buffer : Void*
    esize : Int32
    size : Int32
    nzero : Int32
    flags : Int32
  end

  struct PfiKif
    name : UInt8[16]
    tree : Void*[3]
    packets : UInt64[8] # [inet, inet6][in, out][pass, block]
    bytes : UInt64[8]
    tzero : UInt32
    flags : UInt32
    ifp : Void*
    group : Void*
    rulerefs : UInt32
    dynaddrs : Void*[2]
  end

  fun ioctl(fd : LibC::Int, request : LibC::ULong, ...) : LibC::Int
  fun inet_pton(af : LibC::Int, src : LibC::Char*, dst : Void*) : LibC::Int
  fun inet_ntop(af : LibC::Int, src : Void*, dst : LibC::Char*, size : UInt32) : LibC::Char*

  struct Servent
    s_name : LibC::Char*
    s_aliases : LibC::Char**
    s_port : LibC::Int
    s_proto : LibC::Char*
  end

  struct Protoent
    p_name : LibC::Char*
    p_aliases : LibC::Char**
    p_proto : LibC::Int
  end

  fun getservbyname(name : LibC::Char*, proto : LibC::Char*) : Servent*
  fun getservbyport(port : LibC::Int, proto : LibC::Char*) : Servent*
  fun getprotobyname(name : LibC::Char*) : Protoent*
  fun getprotobynumber(proto : LibC::Int) : Protoent*
end

module FreeBSD::PF
  # ioctl request numbers, computed like <sys/ioccom.h> does from the size
  # of the argument struct (so a wrong struct size shows as a wrong number
  # in the layout spec, not as ENOTTY at runtime).
  module IOC
    private IOC_VOID  = 0x20000000_u64
    private IOC_INOUT = 0xc0000000_u64

    def self.io(n : Int) : UInt64
      IOC_VOID | ('D'.ord.to_u64 << 8) | n.to_u64
    end

    def self.iowr(n : Int, size : Int) : UInt64
      IOC_INOUT | ((size.to_u64 & 0x1fff) << 16) | ('D'.ord.to_u64 << 8) | n.to_u64
    end

    NV_SIZE = sizeof(LibPF::PfiocNv)

    DIOCSTART          = io(1)
    DIOCSTOP           = io(2)
    DIOCADDRULENV      = iowr(4, NV_SIZE)
    DIOCGETRULES       = iowr(6, sizeof(LibPF::PfiocRule))
    DIOCGETRULENV      = iowr(7, NV_SIZE)
    DIOCCLRSTATESNV    = iowr(18, NV_SIZE)
    DIOCSETSTATUSIF    = iowr(20, sizeof(LibPF::PfiocIf))
    DIOCGETSTATUSNV    = iowr(21, NV_SIZE)
    DIOCCLRSTATUS      = io(22)
    DIOCSETDEBUG       = iowr(24, sizeof(UInt32))
    DIOCSETTIMEOUT     = iowr(29, sizeof(LibPF::PfiocTm))
    DIOCGETTIMEOUT     = iowr(30, sizeof(LibPF::PfiocTm))
    DIOCCLRRULECTRS    = io(38)
    DIOCGETLIMIT       = iowr(39, sizeof(LibPF::PfiocLimit))
    DIOCSETLIMIT       = iowr(40, sizeof(LibPF::PfiocLimit))
    DIOCKILLSTATESNV   = iowr(41, NV_SIZE)
    DIOCADDETHRULE     = iowr(97, NV_SIZE)
    DIOCGETETHRULE     = iowr(98, NV_SIZE)
    DIOCGETETHRULES    = iowr(99, NV_SIZE)
    DIOCGETETHRULESETS = iowr(100, NV_SIZE)
    DIOCGETETHRULESET  = iowr(101, NV_SIZE)
    DIOCBEGINADDRS     = iowr(51, sizeof(LibPF::PfiocPooladdr))
    DIOCADDADDR        = iowr(52, sizeof(LibPF::PfiocPooladdr))
    DIOCGETADDRS       = iowr(53, sizeof(LibPF::PfiocPooladdr))
    DIOCGETADDR        = iowr(54, sizeof(LibPF::PfiocPooladdr))
    DIOCGETRULESETS    = iowr(58, sizeof(LibPF::PfiocRuleset))
    DIOCGETRULESET     = iowr(59, sizeof(LibPF::PfiocRuleset))
    DIOCRCLRTABLES     = iowr(60, sizeof(LibPF::PfiocTable))
    DIOCRADDTABLES     = iowr(61, sizeof(LibPF::PfiocTable))
    DIOCRDELTABLES     = iowr(62, sizeof(LibPF::PfiocTable))
    DIOCRGETTABLES     = iowr(63, sizeof(LibPF::PfiocTable))
    DIOCRGETTSTATS     = iowr(64, sizeof(LibPF::PfiocTable))
    DIOCRCLRTSTATS     = iowr(65, sizeof(LibPF::PfiocTable))
    DIOCRCLRADDRS      = iowr(66, sizeof(LibPF::PfiocTable))
    DIOCRADDADDRS      = iowr(67, sizeof(LibPF::PfiocTable))
    DIOCRDELADDRS      = iowr(68, sizeof(LibPF::PfiocTable))
    DIOCRSETADDRS      = iowr(69, sizeof(LibPF::PfiocTable))
    DIOCRGETADDRS      = iowr(70, sizeof(LibPF::PfiocTable))
    DIOCRGETASTATS     = iowr(71, sizeof(LibPF::PfiocTable))
    DIOCRCLRASTATS     = iowr(72, sizeof(LibPF::PfiocTable))
    DIOCRTSTADDRS      = iowr(73, sizeof(LibPF::PfiocTable))
    DIOCRSETTFLAGS     = iowr(74, sizeof(LibPF::PfiocTable))
    DIOCRINADEFINE     = iowr(77, sizeof(LibPF::PfiocTable))
    DIOCXBEGIN         = iowr(81, sizeof(LibPF::PfiocTrans))
    DIOCXCOMMIT        = iowr(82, sizeof(LibPF::PfiocTrans))
    DIOCXROLLBACK      = iowr(83, sizeof(LibPF::PfiocTrans))
    DIOCCLRSRCNODES    = io(85)
    DIOCKILLSRCNODES   = iowr(91, sizeof(LibPF::PfiocSrcNodeKill))
    DIOCSETHOSTID      = iowr(86, sizeof(UInt32))
    DIOCIGETIFACES     = iowr(87, sizeof(LibPF::PfiocIface))
    DIOCSETIFFLAG      = iowr(89, sizeof(LibPF::PfiocIface))
    DIOCCLRIFFLAG      = iowr(90, sizeof(LibPF::PfiocIface))
    DIOCSETREASS       = iowr(102, sizeof(UInt32))
  end

  # Kernel constants (<netpfil/pf/pf.h>, <net/pfvar.h>).
  module K
    # fragment reassembly (`set reassemble`)
    PF_REASS_ENABLED = 0x01_u32
    PF_REASS_NODF    = 0x02_u32
    # actions
    PF_PASS          =  0
    PF_DROP          =  1
    PF_SCRUB         =  2
    PF_NOSCRUB       =  3
    PF_NAT           =  4
    PF_NONAT         =  5
    PF_BINAT         =  6
    PF_NOBINAT       =  7
    PF_RDR           =  8
    PF_NORDR         =  9
    PF_SYNPROXY_DROP = 10
    PF_MATCH         = 12
    PF_RT            = 14

    # rule sets
    PF_RULESET_SCRUB  = 0
    PF_RULESET_FILTER = 1
    PF_RULESET_NAT    = 2
    PF_RULESET_BINAT  = 3
    PF_RULESET_RDR    = 4
    PF_RULESET_TABLE  = 6
    PF_RULESET_ETH    = 7

    # address types
    PF_ADDR_ADDRMASK   = 0
    PF_ADDR_NOROUTE    = 1
    PF_ADDR_DYNIFTL    = 2
    PF_ADDR_TABLE      = 3
    PF_ADDR_URPFFAILED = 4
    PF_ADDR_RANGE      = 5

    PFI_AFLAG_NETWORK   = 0x01
    PFI_AFLAG_BROADCAST = 0x02
    PFI_AFLAG_PEER      = 0x04
    PFI_AFLAG_NOALIAS   = 0x08

    # pool options
    PF_POOL_TYPEMASK   = 0x0f
    PF_POOL_STICKYADDR = 0x20

    # route types
    PF_ROUTETO = 2
    PF_DUPTO   = 3
    PF_REPLYTO = 4

    # rule_flag
    PFRULE_RETURNRST    =     0x01
    PFRULE_RETURNICMP   =     0x04
    PFRULE_RETURN       =     0x08
    PFRULE_NOSYNC       =     0x10
    PFRULE_SRCTRACK     =     0x20
    PFRULE_RULESRCTRACK =     0x40
    PFRULE_IFBOUND      = 0x010000
    PFRULE_STATESLOPPY  = 0x020000
    PFRULE_AFTO         = 0x200000
    PFRULE_DN_IS_PIPE   =     0x40
    PFRULE_DN_IS_QUEUE  =     0x80

    PF_FLUSH        = 0x01
    PF_FLUSH_GLOBAL = 0x02

    # log
    PF_LOG     = 0x01
    PF_LOG_ALL = 0x02

    PFSTATE_SETPRIO = 0x0200
    PF_PRIO_ZERO    =   0xff

    PF_NAT_PROXY_PORT_LOW  = 50001
    PF_NAT_PROXY_PORT_HIGH = 65535

    PFR_TFLAG_PERSIST    = 0x01
    PFR_TFLAG_CONST      = 0x02
    PFR_TFLAG_ACTIVE     = 0x04
    PFR_TFLAG_REFERENCED = 0x10
    PFR_TFLAG_REFDANCHOR = 0x20
    PFR_TFLAG_COUNTERS   = 0x40
    PFR_FLAG_ADDRSTOO    = 0x10
    PFR_FLAG_FEEDBACK    = 0x04
    PFR_FLAG_ALLRSETS    = 0x40

    PFI_IFLAG_SKIP = 0x100

    # return-icmp defaults: (ICMP_UNREACH << 8) | ICMP_UNREACH_PORT and
    # (ICMP6_DST_UNREACH << 8) | ICMP6_DST_UNREACH_NOPORT
    RETURN_ICMP_DEFAULT  = (3 << 8) | 3
    RETURN_ICMP6_DEFAULT = (1 << 8) | 4

    AF_INET  =  2
    AF_INET6 = 28
  end
end
