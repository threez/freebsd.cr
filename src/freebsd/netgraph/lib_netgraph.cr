# libnetgraph(3) and the generic netgraph messages (<netgraph.h>,
# <netgraph/ng_message.h>, FreeBSD 15.1); checked against the headers by
# spec/netgraph/layout_spec.cr.
{% if flag?(:freebsd) %}
  @[Link("netgraph")]
  lib LibNetgraph
    NG_NODESIZ   =  32
    NG_HOOKSIZ   =  32
    NG_TYPESIZ   =  32
    NG_PATHSIZ   = 512
    NG_CMDSTRSIZ =  32

    NGM_GENERIC_COOKIE = 1137070366_u32
    NGM_READONLY       = 0x10000000_u32
    NGM_HASREPLY       = 0x20000000_u32
    NGM_SHUTDOWN       =          1_u32
    NGM_MKPEER         =          2_u32
    NGM_CONNECT        =          3_u32
    NGM_NAME           =          4_u32
    NGM_RMHOOK         =          5_u32
    NGM_NODEINFO       = 6_u32 | NGM_READONLY | NGM_HASREPLY
    NGM_LISTHOOKS      = 7_u32 | NGM_READONLY | NGM_HASREPLY
    NGM_LISTNODES      = 9_u32 | NGM_READONLY | NGM_HASREPLY

    struct NgMsghdr
      version : UInt8
      spare : UInt8
      spare2 : UInt16
      arglen : UInt32
      cmd : UInt32
      flags : UInt32
      token : UInt32
      typecookie : UInt32
      cmdstr : UInt8[32]
    end

    struct Pollfd
      fd : LibC::Int
      events : Int16
      revents : Int16
    end

    struct Nodeinfo
      name : UInt8[32]
      type : UInt8[32]
      id : UInt32
      hooks : UInt32
    end

    struct Linkinfo
      ourhook : UInt8[32]
      peerhook : UInt8[32]
      nodeinfo : Nodeinfo
    end

    struct NgmMkpeer
      type : UInt8[32]
      ourhook : UInt8[32]
      peerhook : UInt8[32]
    end

    struct NgmConnect
      path : UInt8[512]
      ourhook : UInt8[32]
      peerhook : UInt8[32]
    end

    struct NgmName
      name : UInt8[32]
    end

    struct NgmRmhook
      ourhook : UInt8[32]
    end

    fun NgMkSockNode(name : LibC::Char*, csp : LibC::Int*, dsp : LibC::Int*) : LibC::Int
    fun NgNameNode(cs : LibC::Int, path : LibC::Char*, fmt : LibC::Char*, ...) : LibC::Int
    fun NgSendMsg(cs : LibC::Int, path : LibC::Char*, cookie : LibC::Int, cmd : LibC::Int, arg : Void*, arglen : LibC::SizeT) : LibC::Int
    fun NgSendAsciiMsg(cs : LibC::Int, path : LibC::Char*, fmt : LibC::Char*, ...) : LibC::Int
    fun NgAllocRecvMsg(cs : LibC::Int, rep : Void**, path : LibC::Char*) : LibC::Int
    fun NgAllocRecvAsciiMsg(cs : LibC::Int, rep : Void**, path : LibC::Char*) : LibC::Int
    fun NgSendData(ds : LibC::Int, hook : LibC::Char*, buf : UInt8*, len : LibC::SizeT) : LibC::Int
    fun NgRecvData(ds : LibC::Int, buf : UInt8*, len : LibC::SizeT, hook : LibC::Char*) : LibC::Int
    fun dup(fd : LibC::Int) : LibC::Int
    fun fcntl(fd : LibC::Int, cmd : LibC::Int, ...) : LibC::Int
    fun poll(fds : Pollfd*, nfds : LibC::UInt, timeout : LibC::Int) : LibC::Int
    fun NgSetDebug(level : LibC::Int) : LibC::Int
    fun NgSetErrLog(log : Void*, logx : Void*) : Void
  end
{% end %}
