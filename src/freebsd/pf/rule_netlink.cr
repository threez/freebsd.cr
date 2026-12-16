module FreeBSD::PF
  # :nodoc:
  # pf's netlink rule interface (netpfil/pf/pf_nl.h): the only one in 15.1
  # that carries every pool of a rule (`rdr-to`, `nat-to`, `route-to`) and
  # `af-to`.
  module Netlink
    PFNL_CMD_ADDRULE     =  5_u8
    PFNL_CMD_GETRULES    =  6_u8
    PFNL_CMD_GETRULE     =  7_u8
    PFNL_CMD_BEGIN_ADDRS = 19_u8
    PFNL_CMD_ADD_ADDR    = 20_u8

    PF_ART_TICKET      = 1
    PF_ART_POOL_TICKET = 2
    PF_ART_ANCHOR      = 3
    PF_ART_ANCHOR_CALL = 4
    PF_ART_RULE        = 5

    PF_GR_ANCHOR = 1
    PF_GR_ACTION = 2
    PF_GR_NR     = 3
    PF_GR_TICKET = 4
    PF_GR_CLEAR  = 5

    PF_BA_TICKET = 1

    PF_RAT_ADDR     = 1
    PF_RAT_SRC_PORT = 2
    PF_RAT_DST_PORT = 3
    PF_RAT_NEG      = 4
    PF_RAT_OP       = 5

    PF_LT_LABEL   = 1
    PF_TT_TIMEOUT = 1

    PF_PT_KEY            = 1
    PF_PT_TBLIDX         = 3
    PF_PT_PROXY_SRC_PORT = 4
    PF_PT_PROXY_DST_PORT = 5
    PF_PT_OPTS           = 6

    PF_RT_SRC                     =  1
    PF_RT_DST                     =  2
    PF_RT_LABELS                  =  4
    PF_RT_IFNAME                  =  5
    PF_RT_TAGNAME                 =  8
    PF_RT_MATCH_TAGNAME           =  9
    PF_RT_OVERLOAD_TBLNAME        = 10
    PF_RT_RPOOL_RDR               = 11
    PF_RT_RTABLEID                = 13
    PF_RT_TIMEOUT                 = 14
    PF_RT_MAX_STATES              = 15
    PF_RT_MAX_SRC_NODES           = 16
    PF_RT_MAX_SRC_STATES          = 17
    PF_RT_MAX_SRC_CONN_RATE_LIMIT = 18
    PF_RT_MAX_SRC_CONN_RATE_SECS  = 19
    PF_RT_DNPIPE                  = 20
    PF_RT_DNRPIPE                 = 21
    PF_RT_DNFLAGS                 = 22
    PF_RT_NR                      = 23
    PF_RT_PROB                    = 24
    PF_RT_RETURN_ICMP             = 27
    PF_RT_RETURN_ICMP6            = 28
    PF_RT_SCRUB_FLAGS             = 30
    PF_RT_RULE_FLAG               = 33
    PF_RT_ACTION                  = 34
    PF_RT_DIRECTION               = 35
    PF_RT_LOG                     = 36
    PF_RT_LOGIF                   = 37
    PF_RT_QUICK                   = 38
    PF_RT_IF_NOT                  = 39
    PF_RT_MATCH_TAG_NOT           = 40
    PF_RT_NATPASS                 = 41
    PF_RT_KEEP_STATE              = 42
    PF_RT_AF                      = 43
    PF_RT_PROTO                   = 44
    PF_RT_FLAGS                   = 47
    PF_RT_FLAGSET                 = 48
    PF_RT_ALLOW_OPTS              = 50
    PF_RT_RT                      = 51
    PF_RT_RETURN_TTL              = 52
    PF_RT_FLUSH                   = 57
    PF_RT_PRIO                    = 58
    PF_RT_SET_PRIO                = 59
    PF_RT_SET_PRIO_REPLY          = 60
    PF_RT_PACKETS_IN              = 63
    PF_RT_PACKETS_OUT             = 64
    PF_RT_BYTES_IN                = 65
    PF_RT_BYTES_OUT               = 66
    PF_RT_EVALUATIONS             = 67
    PF_RT_STATES_CUR              = 69
    PF_RT_STATES_TOTAL            = 70
    PF_RT_SRC_NODES               = 71
    PF_RT_ANCHOR_CALL             = 72
    PF_RT_MAX_SRC_CONN            = 74
    PF_RT_RPOOL_NAT               = 75
    PF_RT_NAF                     = 76
    PF_RT_RPOOL_RT                = 77

    def self.attr_u64(io : IO, type : Int, value : UInt64) : Nil
      bytes = Bytes.new(8)
      IO::ByteFormat::SystemEndian.encode(value, bytes)
      FreeBSD::Netlink.attr(io, type, bytes)
    end

    def self.nested(io : IO, type : Int, & : IO ->) : Nil
      FreeBSD::Netlink.nested(io, type) { |inner| yield inner }
    end

    def self.find(attrs : Array(Attr), type : Int) : Attr?
      attrs.find { |attr| attr.type == type }
    end
  end

  struct Address
    # :nodoc:
    # A `pf_addr_wrap` as pf's netlink attributes (PF_AT_*).
    def to_nl(io : IO, type : Int, family : Family) : Nil
      v = union_bytes(family)
      Netlink.nested(io, type) do |wrap|
        Netlink.attr(wrap, Netlink::PF_AT_ADDR, v[0, 16])
        Netlink.attr(wrap, Netlink::PF_AT_MASK, v[16, 16])
        Netlink.attr_u8(wrap, Netlink::PF_AT_TYPE, kernel_type)
        Netlink.attr_u8(wrap, Netlink::PF_AT_IFLAGS, @interface_flags.value)
        Netlink.attr_string(wrap, Netlink::PF_AT_IFNAME, @name || "") if @kind.interface?
        Netlink.attr_string(wrap, Netlink::PF_AT_TABLENAME, @name || "") if @kind.table?
      end
    end
  end

  class Pool
    # :nodoc:
    def to_nl(io : IO, type : Int) : Nil
      Netlink.nested(io, type) do |pool|
        Netlink.attr(pool, Netlink::PF_PT_KEY, @key)
        Netlink.attr_u32(pool, Netlink::PF_PT_TBLIDX, 0_u32)
        Netlink.attr_u16(pool, Netlink::PF_PT_PROXY_SRC_PORT, @proxy_port[0])
        Netlink.attr_u16(pool, Netlink::PF_PT_PROXY_DST_PORT, @proxy_port[1])
        Netlink.attr_u8(pool, Netlink::PF_PT_OPTS, opts)
      end
    end

    # :nodoc:
    def self.from_nl(attrs : Array(Netlink::Attr)) : Pool
      pool = Pool.new
      Netlink.find(attrs, Netlink::PF_PT_KEY).try { |attr| pool.key = attr.data.dup if attr.data.size == 16 }
      pool.proxy_port = {Netlink.find(attrs, Netlink::PF_PT_PROXY_SRC_PORT).try(&.u16) || 0_u16,
                         Netlink.find(attrs, Netlink::PF_PT_PROXY_DST_PORT).try(&.u16) || 0_u16}
      opts = Netlink.find(attrs, Netlink::PF_PT_OPTS).try(&.u8) || 0_u8
      pool.type = PoolType.from_value?(opts & K::PF_POOL_TYPEMASK) || PoolType::None
      pool.sticky_address = opts & K::PF_POOL_STICKYADDR != 0
      pool
    end
  end

  class Rule
    # :nodoc:
    # The kernel's rule as pf's netlink attributes (`PFNL_CMD_ADDRULE`).
    def to_nl(io : IO) : Nil # ameba:disable Metrics/CyclomaticComplexity
      rule_addr_nl(io, Netlink::PF_RT_SRC, @from, @from_port)
      rule_addr_nl(io, Netlink::PF_RT_DST, @to, @to_port)
      unless @labels.empty?
        Netlink.nested(io, Netlink::PF_RT_LABELS) do |labels|
          @labels.each { |label| Netlink.attr_string(labels, Netlink::PF_LT_LABEL, label) }
        end
      end
      Netlink.attr_string(io, Netlink::PF_RT_IFNAME, @interface || "")
      Netlink.attr_string(io, Netlink::PF_RT_TAGNAME, @tag || "")
      Netlink.attr_string(io, Netlink::PF_RT_MATCH_TAGNAME, @tagged || "")
      Netlink.attr_string(io, Netlink::PF_RT_OVERLOAD_TBLNAME, @overload_table || "")
      kernel_rdr_pool.to_nl(io, Netlink::PF_RT_RPOOL_RDR)
      @nat_pool.to_nl(io, Netlink::PF_RT_RPOOL_NAT)
      (@route.none? ? Pool.new : @pool).to_nl(io, Netlink::PF_RT_RPOOL_RT)
      Netlink.attr_u32(io, Netlink::PF_RT_RTABLEID, @rtable.to_u32!)
      Netlink.nested(io, Netlink::PF_RT_TIMEOUT) do |timeouts|
        @timeouts.each { |value| Netlink.attr_u32(timeouts, Netlink::PF_TT_TIMEOUT, value) }
      end
      Netlink.attr_u32(io, Netlink::PF_RT_MAX_STATES, @max_states)
      Netlink.attr_u32(io, Netlink::PF_RT_MAX_SRC_NODES, @max_src_nodes)
      Netlink.attr_u32(io, Netlink::PF_RT_MAX_SRC_STATES, @max_src_states)
      Netlink.attr_u32(io, Netlink::PF_RT_MAX_SRC_CONN, @max_src_conn)
      Netlink.attr_u32(io, Netlink::PF_RT_MAX_SRC_CONN_RATE_LIMIT, @max_src_conn_rate[0])
      Netlink.attr_u32(io, Netlink::PF_RT_MAX_SRC_CONN_RATE_SECS, @max_src_conn_rate[1])
      Netlink.attr_u32(io, Netlink::PF_RT_PROB, @probability)
      target = @dummynet
      Netlink.attr_u16(io, Netlink::PF_RT_DNPIPE, target.try(&.number) || 0_u16)
      Netlink.attr_u16(io, Netlink::PF_RT_DNRPIPE, target.try(&.reply_number) || 0_u16)
      Netlink.attr_u32(io, Netlink::PF_RT_DNFLAGS, target.try(&.flags) || 0_u32)
      Netlink.attr_u16(io, Netlink::PF_RT_RETURN_ICMP, @return_icmp)
      Netlink.attr_u16(io, Netlink::PF_RT_RETURN_ICMP6, @return_icmp6)
      Netlink.attr_u16(io, Netlink::PF_RT_SCRUB_FLAGS, (@set_prio ? K::PFSTATE_SETPRIO : 0).to_u16)
      Netlink.attr_u32(io, Netlink::PF_RT_RULE_FLAG, rule_flag)
      Netlink.attr_u8(io, Netlink::PF_RT_ACTION, @action.value)
      Netlink.attr_u8(io, Netlink::PF_RT_DIRECTION, @direction.value)
      log = 0_u8
      log |= K::PF_LOG if @log
      log |= K::PF_LOG_ALL if @log && @log_all
      Netlink.attr_u8(io, Netlink::PF_RT_LOG, log)
      Netlink.attr_u8(io, Netlink::PF_RT_LOGIF, @log ? @log_interface : 0_u8)
      Netlink.attr_u8(io, Netlink::PF_RT_QUICK, @quick ? 1_u8 : 0_u8)
      Netlink.attr_u8(io, Netlink::PF_RT_IF_NOT, @interface_negated ? 1_u8 : 0_u8)
      Netlink.attr_u8(io, Netlink::PF_RT_MATCH_TAG_NOT, @tagged_negated ? 1_u8 : 0_u8)
      Netlink.attr_u8(io, Netlink::PF_RT_NATPASS, @pass_through ? 1_u8 : 0_u8)
      Netlink.attr_u8(io, Netlink::PF_RT_KEEP_STATE, @state.value)
      Netlink.attr_u8(io, Netlink::PF_RT_AF, @family.value)
      Netlink.attr_u8(io, Netlink::PF_RT_NAF, @af_to.value)
      Netlink.attr_u8(io, Netlink::PF_RT_PROTO, @proto)
      Netlink.attr_u8(io, Netlink::PF_RT_FLAGS, @tcp_flags)
      Netlink.attr_u8(io, Netlink::PF_RT_FLAGSET, @tcp_flagset)
      Netlink.attr_u8(io, Netlink::PF_RT_ALLOW_OPTS, @allow_opts ? 1_u8 : 0_u8)
      Netlink.attr_u8(io, Netlink::PF_RT_RT, @route.value)
      Netlink.attr_u8(io, Netlink::PF_RT_RETURN_TTL, @return_ttl)
      flush = 0_u8
      flush |= K::PF_FLUSH if @overload_flush
      flush |= K::PF_FLUSH_GLOBAL if @overload_flush_global
      Netlink.attr_u8(io, Netlink::PF_RT_FLUSH, flush)
      Netlink.attr_u8(io, Netlink::PF_RT_PRIO, prio_value)
      prios = @set_prio || {0_u8, 0_u8}
      Netlink.attr_u8(io, Netlink::PF_RT_SET_PRIO, prios[0])
      Netlink.attr_u8(io, Netlink::PF_RT_SET_PRIO_REPLY, prios[1])
    end

    # :nodoc:
    # The pool the kernel keeps as `rdr`: the target of nat, rdr and binat
    # rules, or the `rdr-to` (and `af-to … to`) pool of a filter rule.
    def kernel_rdr_pool : Pool
      @action.translation? ? @pool : @rdr_pool
    end

    # :nodoc:
    # The pools whose addresses go to the kernel, with their `which`.
    def kernel_pools : Array({Int32, Pool})
      pools = [] of {Int32, Pool}
      if @action.translation?
        pools << {K::PF_RDR, @pool}
      else
        pools << {K::PF_RDR, @rdr_pool}
        pools << {K::PF_RT, @pool} unless @route.none?
      end
      pools << {K::PF_NAT, @nat_pool}
      pools.reject(&.[1].empty?)
    end

    # :nodoc:
    # The pools to read back after `PFNL_CMD_GETRULE`, with their `which`.
    def kernel_read_pools : Array({Int32, Pool})
      pools = [] of {Int32, Pool}
      if @action.translation?
        pools << {K::PF_RDR, @pool} unless @action.no_nat? || @action.no_rdr? || @action.no_binat?
      else
        pools << {K::PF_RDR, @rdr_pool}
        pools << {K::PF_RT, @pool} unless @route.none?
        pools << {K::PF_NAT, @nat_pool}
      end
      pools
    end

    private def rule_addr_nl(io : IO, type : Int, address : Address, port : Port) : Nil
      Netlink.nested(io, type) do |child|
        address.positive.to_nl(child, Netlink::PF_RAT_ADDR, @family)
        Netlink.attr_u16(child, Netlink::PF_RAT_SRC_PORT, Port.htons(port.low))
        Netlink.attr_u16(child, Netlink::PF_RAT_DST_PORT, Port.htons(port.high))
        Netlink.attr_u8(child, Netlink::PF_RAT_NEG, address.negated? ? 1_u8 : 0_u8)
        Netlink.attr_u8(child, Netlink::PF_RAT_OP, port.op.value)
      end
    end

    # :nodoc:
    # Decodes a rule from pf's netlink attributes (`PFNL_CMD_GETRULE`).
    def self.from_nl(attrs : Array(Netlink::Attr)) : Rule
      action = Netlink.find(attrs, Netlink::PF_RT_ACTION).try(&.u8) || 0_u8
      rule = Rule.new(Action.from_value?(action) || Action::Pass)
      rule.read_nl(attrs)
      rule
    end

    protected def read_nl(attrs : Array(Netlink::Attr)) : Nil # ameba:disable Metrics/CyclomaticComplexity
      u8 = ->(type : Int32) { Netlink.find(attrs, type).try(&.u8) || 0_u8 }
      u16 = ->(type : Int32) { Netlink.find(attrs, type).try(&.u16) || 0_u16 }
      u32 = ->(type : Int32) { Netlink.find(attrs, type).try(&.u32) || 0_u32 }
      u64 = ->(type : Int32) { Netlink.find(attrs, type).try(&.u64) || 0_u64 }
      text = ->(type : Int32) { Netlink.find(attrs, type).try(&.string).presence }
      @nr = u32.call(Netlink::PF_RT_NR)
      @direction = Direction.from_value?(u8.call(Netlink::PF_RT_DIRECTION)) || Direction::Both
      @quick = u8.call(Netlink::PF_RT_QUICK) != 0
      log = u8.call(Netlink::PF_RT_LOG)
      @log = log & K::PF_LOG != 0
      @log_all = log & K::PF_LOG_ALL != 0
      @log_interface = u8.call(Netlink::PF_RT_LOGIF)
      @interface = text.call(Netlink::PF_RT_IFNAME)
      @interface_negated = u8.call(Netlink::PF_RT_IF_NOT) != 0
      @family = Family.from_value?(u8.call(Netlink::PF_RT_AF)) || Family::Unspec
      @af_to = Family.from_value?(u8.call(Netlink::PF_RT_NAF)) || Family::Unspec
      @proto = u8.call(Netlink::PF_RT_PROTO)
      @from, @from_port = Rule.rule_addr_from_nl(Netlink.find(attrs, Netlink::PF_RT_SRC), @family)
      @to, @to_port = Rule.rule_addr_from_nl(Netlink.find(attrs, Netlink::PF_RT_DST), @family)
      @tcp_flags = u8.call(Netlink::PF_RT_FLAGS)
      @tcp_flagset = u8.call(Netlink::PF_RT_FLAGSET)
      @state = StateMode.from_value?(u8.call(Netlink::PF_RT_KEEP_STATE)) || StateMode::None
      self.rule_flag = u32.call(Netlink::PF_RT_RULE_FLAG)
      @return_ttl = u8.call(Netlink::PF_RT_RETURN_TTL)
      @return_icmp = u16.call(Netlink::PF_RT_RETURN_ICMP)
      @return_icmp6 = u16.call(Netlink::PF_RT_RETURN_ICMP6)
      @max_states = u32.call(Netlink::PF_RT_MAX_STATES)
      @max_src_nodes = u32.call(Netlink::PF_RT_MAX_SRC_NODES)
      @max_src_states = u32.call(Netlink::PF_RT_MAX_SRC_STATES)
      @max_src_conn = u32.call(Netlink::PF_RT_MAX_SRC_CONN)
      @max_src_conn_rate = {u32.call(Netlink::PF_RT_MAX_SRC_CONN_RATE_LIMIT), u32.call(Netlink::PF_RT_MAX_SRC_CONN_RATE_SECS)}
      @overload_table = text.call(Netlink::PF_RT_OVERLOAD_TBLNAME)
      flush = u8.call(Netlink::PF_RT_FLUSH)
      @overload_flush = flush & K::PF_FLUSH != 0
      @overload_flush_global = flush & K::PF_FLUSH_GLOBAL != 0
      if timeouts = Netlink.find(attrs, Netlink::PF_RT_TIMEOUT)
        # 15.1 writes each entry with type PF_RT_TIMEOUT, but reads PF_TT_TIMEOUT.
        values = timeouts.nested.map(&.u32)
        @timeouts = Array(UInt32).new(LibPF::PFTM_MAX) { |i| values[i]? || 0_u32 }
      end
      @labels = Netlink.find(attrs, Netlink::PF_RT_LABELS).try(&.nested.map(&.string).reject(&.empty?)) || [] of String
      @tag = text.call(Netlink::PF_RT_TAGNAME)
      @tagged = text.call(Netlink::PF_RT_MATCH_TAGNAME)
      @tagged_negated = u8.call(Netlink::PF_RT_MATCH_TAG_NOT) != 0
      prio = u8.call(Netlink::PF_RT_PRIO)
      @prio = prio.zero? ? nil : (prio == K::PF_PRIO_ZERO ? 0_u8 : prio)
      if u16.call(Netlink::PF_RT_SCRUB_FLAGS) & K::PFSTATE_SETPRIO != 0
        @set_prio = {u8.call(Netlink::PF_RT_SET_PRIO), u8.call(Netlink::PF_RT_SET_PRIO_REPLY)}
      end
      @rtable = u32.call(Netlink::PF_RT_RTABLEID).to_i32!
      @probability = u32.call(Netlink::PF_RT_PROB)
      @dummynet = DummynetTarget.from_kernel(u16.call(Netlink::PF_RT_DNPIPE), u16.call(Netlink::PF_RT_DNRPIPE),
        u32.call(Netlink::PF_RT_DNFLAGS))
      @allow_opts = u8.call(Netlink::PF_RT_ALLOW_OPTS) != 0
      @pass_through = u8.call(Netlink::PF_RT_NATPASS) != 0
      @route = RouteType.from_value?(u8.call(Netlink::PF_RT_RT)) || RouteType::None
      pool = ->(type : Int32) { Netlink.find(attrs, type).try { |attr| Pool.from_nl(attr.nested) } || Pool.new }
      rdr = pool.call(Netlink::PF_RT_RPOOL_RDR)
      if @action.translation?
        @pool = rdr
      else
        @rdr_pool = rdr
        @pool = pool.call(Netlink::PF_RT_RPOOL_RT) unless @route.none?
      end
      @nat_pool = pool.call(Netlink::PF_RT_RPOOL_NAT)
      @anchor_call = text.call(Netlink::PF_RT_ANCHOR_CALL)
      @evaluations = u64.call(Netlink::PF_RT_EVALUATIONS)
      @packets = {u64.call(Netlink::PF_RT_PACKETS_IN), u64.call(Netlink::PF_RT_PACKETS_OUT)}
      @bytes = {u64.call(Netlink::PF_RT_BYTES_IN), u64.call(Netlink::PF_RT_BYTES_OUT)}
      @states_current = u64.call(Netlink::PF_RT_STATES_CUR)
      @states_total = u64.call(Netlink::PF_RT_STATES_TOTAL)
      @source_nodes = u64.call(Netlink::PF_RT_SRC_NODES)
    end

    # :nodoc:
    def self.rule_addr_from_nl(attr : Netlink::Attr?, family : Family) : {Address, Port}
      return {Address.any, Port::NONE} unless attr
      fields = attr.nested
      negated = (Netlink.find(fields, Netlink::PF_RAT_NEG).try(&.u8) || 0_u8) != 0
      address = Netlink.find(fields, Netlink::PF_RAT_ADDR).try { |wrap| Address.from_nl(wrap.nested, family) } || Address.any
      address = address.negate if negated
      op = Port::Op.from_value?(Netlink.find(fields, Netlink::PF_RAT_OP).try(&.u8) || 0_u8) || Port::Op::None
      low = Port.ntohs(Netlink.find(fields, Netlink::PF_RAT_SRC_PORT).try(&.u16) || 0_u16)
      high = Port.ntohs(Netlink.find(fields, Netlink::PF_RAT_DST_PORT).try(&.u16) || 0_u16)
      {address, Port.new(op, low, high)}
    end
  end
end
