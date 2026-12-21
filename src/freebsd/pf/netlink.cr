module FreeBSD::PF
  # :nodoc:
  # pf's generic netlink family "pfctl", for what 15.1 only exposes that way
  # (the state table, pool addresses), on top of `FreeBSD::Netlink`.
  module Netlink
    alias Attr = FreeBSD::Netlink::Attr

    NLM_F_DUMP = FreeBSD::Netlink::NLM_F_DUMP

    # pf's netlink family (netpfil/pf/pf_nl.h)
    PFNL_CMD_GETSTATES =  1_u8
    PFNL_CMD_GET_ADDRS = 21_u8
    PFNL_CMD_GET_ADDR  = 22_u8
    PF_AA_TICKET       =     2
    PF_AA_NR           =     3
    PF_AA_R_NUM        =     4
    PF_AA_R_ACTION     =     5
    PF_AA_AF           =     7
    PF_AA_ANCHOR       =     8
    PF_AA_ADDR         =     9
    PF_AA_WHICH        =    10
    PF_PA_ADDR         =     1
    PF_PA_IFNAME       =     2
    PF_AT_ADDR         =     1
    PF_AT_MASK         =     2
    PF_AT_IFNAME       =     3
    PF_AT_TABLENAME    =     4
    PF_AT_TYPE         =     5
    PF_AT_IFLAGS       =     6

    # The id of the "pfctl" family (or another generic netlink family).
    def self.family_id(name : String) : UInt16
      FreeBSD::Netlink.genl_family_id(name) ||
        raise SystemError.new("netlink", "netlink family #{name.inspect} not found (is pf.ko loaded?)")
    rescue ex : FreeBSD::Netlink::Error
      raise Error.from_errno("netlink", ex.errno)
    end

    # Sends one request and yields the attributes of every reply.
    def self.request(family : UInt16, cmd : UInt8, flags : Int, body : Bytes, & : Array(Attr) ->) : Nil
      FreeBSD::Netlink.genl_request(family, cmd, flags, body) { |attrs| yield attrs }
    rescue ex : FreeBSD::Netlink::Error
      raise Error.from_errno("netlink", ex.errno, ex.kernel_message)
    end

    def self.attr(io : IO, type : Int, data : Bytes) : Nil
      FreeBSD::Netlink.attr(io, type, data)
    end

    def self.attr_string(io : IO, type : Int, value : String) : Nil
      PF.check_text!(value, "netlink attribute #{type}")
      FreeBSD::Netlink.attr_string(io, type, value)
    rescue ex : FreeBSD::Netlink::InvalidError
      raise InvalidError.new("netlink", ex.message || "NUL byte in string", Errno::EINVAL)
    end

    def self.attr_u8(io : IO, type : Int, value : UInt8) : Nil
      FreeBSD::Netlink.attr_u8(io, type, value)
    end

    def self.attr_u16(io : IO, type : Int, value : UInt16) : Nil
      FreeBSD::Netlink.attr_u16(io, type, value)
    end

    def self.attr_u32(io : IO, type : Int, value : UInt32) : Nil
      FreeBSD::Netlink.attr_u32(io, type, value)
    end
  end
end
