module FreeBSD::PF
  # A source tracking node (`pfctl -s Sources`): per-source state for
  # `max-src-*` limits, sticky-address and source-hash translation, and
  # route-to pools.
  struct SourceNode
    # Why the node exists (`PF_SN_*`).
    enum Kind : UInt8
      # `max-src-nodes`, `max-src-states`, `max-src-conn` (source-track).
      Limit = 0
      # A translation pool (sticky-address, source-hash).
      Nat = 1
      # A route-to pool.
      Route = 2
    end

    # The source address.
    getter address : String
    getter family : Family
    # The address the source was mapped to (translation, route-to), if any.
    getter mapped_address : String?
    getter kind : Kind
    # The number of the rule that made the node, in its rule set.
    getter rule : UInt32
    # The action of that rule (its rule set).
    getter rule_action : Action
    getter states : UInt32
    getter connections : UInt32
    # Packets and bytes, {in, out}.
    getter packets : {UInt64, UInt64}
    getter bytes : {UInt64, UInt64}
    # Time since creation, and until the node expires (zero while it has
    # states).
    getter age : Time::Span
    getter expires_in : Time::Span
    # `max-src-conn-rate` tracking: {limit, seconds, current count}.
    getter connection_rate : {UInt32, UInt32, UInt32}

    def initialize(@address, @family, @mapped_address, @kind, @rule, @rule_action, @states, @connections,
                   @packets, @bytes, @age, @expires_in, @connection_rate)
    end

    # :nodoc:
    def self.from_nl(attrs : Array(Netlink::Attr)) : SourceNode # ameba:disable Metrics/CyclomaticComplexity
      get = ->(type : Int32) { Netlink.find(attrs, type) }
      u8 = ->(type : Int32) { get.call(type).try(&.u8) || 0_u8 }
      u32 = ->(type : Int32) { get.call(type).try(&.u32) || 0_u32 }
      u64 = ->(type : Int32) { get.call(type).try(&.u64) || 0_u64 }
      family = Family.from_value?(u8.call(Netlink::PF_SN_AF)) || Family::Unspec
      mapped_family = Family.from_value?(u8.call(Netlink::PF_SN_RAF)) || family
      address = ip(get.call(Netlink::PF_SN_ADDR), family) || "?"
      mapped = ip(get.call(Netlink::PF_SN_RADDR), mapped_family)
      mapped = nil if mapped.try { |text| text == "0.0.0.0" || text == "::" }
      rate = get.call(Netlink::PF_SN_CONNECTION_RATE).try(&.nested) || [] of Netlink::Attr
      rate_value = ->(type : Int32) { Netlink.find(rate, type).try(&.u32) || 0_u32 }
      new(address, family, mapped, Kind.from_value?(u8.call(Netlink::PF_SN_NODE_TYPE)) || Kind::Limit,
        u32.call(Netlink::PF_SN_RULE_NR), Action.from_value?(u8.call(Netlink::PF_SN_RULE_TYPE)) || Action::Pass,
        u32.call(Netlink::PF_SN_STATES), u32.call(Netlink::PF_SN_CONNECTIONS),
        {u64.call(Netlink::PF_SN_PACKETS_IN), u64.call(Netlink::PF_SN_PACKETS_OUT)},
        {u64.call(Netlink::PF_SN_BYTES_IN), u64.call(Netlink::PF_SN_BYTES_OUT)},
        u64.call(Netlink::PF_SN_CREATION).to_i64.seconds, u64.call(Netlink::PF_SN_EXPIRE).to_i64.seconds,
        {rate_value.call(Netlink::PF_TH_LIMIT), rate_value.call(Netlink::PF_TH_SECONDS), rate_value.call(Netlink::PF_TH_COUNT)})
    end

    private def self.ip(attr : Netlink::Attr?, family : Family) : String?
      return unless attr && attr.data.size >= 16
      Address.format_ip(attr.data[0, family.inet? ? 4 : 16].dup, family.unspec? ? Family::Inet6 : family)
    end

    # `"192.0.2.7 -> 198.51.100.1 ( states 2, connections 1, rate 0/10s )"`,
    # like `pfctl -s Sources`.
    def to_s(io : IO) : Nil
      io << address
      mapped_address.try { |mapped| io << " -> " << mapped }
      io << " ( states " << states << ", connections " << connections
      io << ", rate " << connection_rate[2] << '/' << connection_rate[1] << 's' if connection_rate[1] > 0
      io << " )"
    end

    def inspect(io : IO) : Nil
      io << "#<FreeBSD::PF::SourceNode " << self << '>'
    end
  end

  module Netlink
    PFNL_CMD_GET_SRCNODES = 25_u8

    PF_SN_ADDR            =  1
    PF_SN_RADDR           =  2
    PF_SN_RULE_NR         =  3
    PF_SN_BYTES_IN        =  4
    PF_SN_BYTES_OUT       =  5
    PF_SN_PACKETS_IN      =  6
    PF_SN_PACKETS_OUT     =  7
    PF_SN_STATES          =  8
    PF_SN_CONNECTIONS     =  9
    PF_SN_AF              = 10
    PF_SN_RULE_TYPE       = 11
    PF_SN_CREATION        = 12
    PF_SN_EXPIRE          = 13
    PF_SN_CONNECTION_RATE = 14
    PF_SN_RAF             = 15
    PF_SN_NODE_TYPE       = 16
    PF_TH_LIMIT           =  1
    PF_TH_SECONDS         =  2
    PF_TH_COUNT           =  3
  end

  # The source tracking nodes (`pfctl -s Sources`).
  def self.source_nodes : Array(SourceNode)
    nodes = [] of SourceNode
    family_id = Netlink.family_id("pfctl")
    # The kernel ends this dump with an ack only (no NLMSG_DONE).
    flags = Netlink::NLM_F_DUMP | FreeBSD::Netlink::NLM_F_ACK
    Netlink.request(family_id, Netlink::PFNL_CMD_GET_SRCNODES, flags, Bytes.empty) do |attrs|
      nodes << SourceNode.from_nl(attrs)
    end
    nodes
  end

  # Removes the source nodes from `from` (to `to`, the address a node maps
  # to), like `pfctl -K host [-K host]`. Returns the number removed.
  #
  # ```
  # FreeBSD::PF.kill_source_nodes("192.0.2.7")
  # FreeBSD::PF.kill_source_nodes("10.0.0.0/8", "198.51.100.1")
  # ```
  def self.kill_source_nodes(from = nil, to = nil) : Int32
    src = from.nil? ? Address.any : Address.parse(from.is_a?(Symbol | Address) ? from : from.to_s)
    dst = to.nil? ? Address.any : Address.parse(to.is_a?(Symbol | Address) ? to : to.to_s)
    {src, dst}.each do |address|
      raise ArgumentError.new("kill_source_nodes takes hosts or networks") unless address.kind.network?
    end
    family = [src.family, dst.family].find { |candidate| !candidate.unspec? } || Family::Unspec
    request = LibPF::PfiocSrcNodeKill.new
    request.af = family.value
    request.src = source_kill_addr(src, family)
    request.dst = source_kill_addr(dst, family)
    ioctl("DIOCKILLSRCNODES", IOC::DIOCKILLSRCNODES, pointerof(request))
    request.killed.to_i32
  end

  private def self.source_kill_addr(address : Address, family : Family) : LibPF::PfRuleAddr
    addr = LibPF::PfRuleAddr.new
    addr.addr = address.positive.to_c_wrap(family)
    addr.neg = address.negated? ? 1_u8 : 0_u8
    addr
  end
end
