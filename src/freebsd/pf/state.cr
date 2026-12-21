module FreeBSD::PF
  # An endpoint of a state: address and port (0 for protocols without
  # ports).
  record Endpoint, family : Family, address : Bytes, port : UInt16 do
    def to_s(io : IO) : Nil
      ip = Address.format_ip(address, family)
      if port == 0
        io << ip
      elsif family.inet6?
        io << '[' << ip << "]:" << port
      else
        io << ip << ':' << port
      end
    end

    # The address as text.
    def ip : String
      Address.format_ip(address, family)
    end
  end

  # One entry of the state table (`pfctl -s states`).
  class State
    TCP_STATES   = %w[CLOSED LISTEN SYN_SENT SYN_RCVD ESTABLISHED CLOSE_WAIT FIN_WAIT_1 CLOSING LAST_ACK FIN_WAIT_2 TIME_WAIT]
    OTHER_STATES = %w[NO_TRAFFIC SINGLE MULTIPLE]

    getter id : UInt64
    getter creator_id : UInt32
    getter interface : String
    getter family : Family
    getter proto : UInt8
    getter direction : Direction
    # Who started the connection, and where to (as seen on the wire).
    getter source : Endpoint
    getter destination : Endpoint
    # The same before translation (differs from source/destination when a
    # nat or rdr rule applied).
    getter stack_source : Endpoint
    getter stack_destination : Endpoint
    # Peer states (TCP: TCPS_*, others: 0 no traffic, 1 single, 2 multiple).
    getter source_state : UInt8
    getter destination_state : UInt8
    # Seconds since creation, and until expiry.
    getter age : Time::Span
    getter expires_in : Time::Span
    # Packets and bytes, {source → destination, destination → source}.
    getter packets : {UInt64, UInt64}
    getter bytes : {UInt64, UInt64}
    # Number of the rule that created the state (in its rule set), if any.
    getter rule : UInt32?

    def initialize(@id, @creator_id, @interface, @family, @proto, @direction, @source, @destination,
                   @stack_source, @stack_destination, @source_state, @destination_state, @age,
                   @expires_in, @packets, @bytes, @rule)
    end

    # True when a translation rule changed the addresses or ports.
    def translated? : Bool
      source != stack_source || destination != stack_destination
    end

    def proto_name : String
      PF.protocol_name(@proto) || @proto.to_s
    end

    # `"ESTABLISHED:ESTABLISHED"`, `"MULTIPLE:SINGLE"`, …
    def state_names : String
      names = @proto == 6 ? TCP_STATES : OTHER_STATES
      "#{names[@source_state]? || @source_state}:#{names[@destination_state]? || @destination_state}"
    end

    def to_s(io : IO) : Nil
      io << @interface << ' ' << proto_name << ' ' << @source
      io << " (" << @stack_source << ')' if @source != @stack_source
      io << " -> " << @destination
      io << " (" << @stack_destination << ')' if @destination != @stack_destination
      io << "  " << state_names
    end

    def inspect(io : IO) : Nil
      io << "#<FreeBSD::PF::State " << self << '>'
    end

    # Removes this state.
    def kill : Int32
      PF.kill_states(id: @id, creator_id: @creator_id)
    end

    # :nodoc:
    def self.from_attrs(attrs : Array(Netlink::Attr)) : State # ameba:disable Metrics/CyclomaticComplexity
      get = ->(type : Int32) { attrs.find { |a| a.type == type } }
      family = Family.from_value?(get.call(19).try(&.u8) || 0_u8) || Family::Unspec
      direction = Direction.from_value?(get.call(22).try(&.u8) || 0_u8) || Direction::Both
      wire = key(get.call(5), family)
      stack = key(get.call(6), family)
      outbound = direction.out?
      peer_state = ->(attr : Netlink::Attr?) do
        attr.try { |peer| peer.nested.find { |field| field.type == 10 }.try(&.u8) } || 0_u8
      end
      rule = get.call(10).try(&.u32)
      new(
        id: get.call(1).try(&.u64) || 0_u64,
        creator_id: get.call(2).try { |a| IO::ByteFormat::BigEndian.decode(UInt32, a.data[0, 4]) } || 0_u32,
        interface: get.call(3).try(&.string) || "",
        family: family,
        proto: get.call(21).try(&.u8) || 0_u8,
        direction: direction,
        source: outbound ? wire[1] : wire[0],
        destination: outbound ? wire[0] : wire[1],
        stack_source: outbound ? stack[1] : stack[0],
        stack_destination: outbound ? stack[0] : stack[1],
        source_state: peer_state.call(get.call(7)),
        destination_state: peer_state.call(get.call(8)),
        age: (get.call(13).try(&.u32) || 0_u32).seconds,
        expires_in: (get.call(14).try(&.u32) || 0_u32).seconds,
        packets: {get.call(15).try(&.u64) || 0_u64, get.call(16).try(&.u64) || 0_u64},
        bytes: {get.call(17).try(&.u64) || 0_u64, get.call(18).try(&.u64) || 0_u64},
        rule: rule == UInt32::MAX ? nil : rule)
    end

    private def self.key(attr : Netlink::Attr?, family : Family) : {Endpoint, Endpoint}
      addrs = [Bytes.new(16), Bytes.new(16)]
      ports = [0_u16, 0_u16]
      key_family = family
      attr.try &.nested.each do |field|
        case field.type
        when 1, 2 then addrs[field.type - 1] = Address.pad16(field.data)
        when 3, 4 then ports[field.type - 3] = Port.ntohs(field.u16)
        when 5    then key_family = Family.from_value?(field.u8) || family
        end
      end
      {Endpoint.new(key_family, addrs[0], ports[0]), Endpoint.new(key_family, addrs[1], ports[1])}
    end
  end

  # The state table (`pfctl -s states`), optionally only the states of an
  # interface, protocol or address family, or involving an address.
  def self.states(interface : String? = nil, proto : String | Symbol | Int? = nil,
                  family : Family? = nil, address : String? = nil) : Array(State)
    body = IO::Memory.new
    Netlink.attr_string(body, 3, interface) if interface
    Netlink.attr_u8(body, 19, family.value) if family && !family.unspec?
    Netlink.attr_u16(body, 21, protocol_number(proto).to_u16) if proto
    if address
      parsed = Address.parse(address)
      raise ArgumentError.new("states(address:) takes a host or network") unless parsed.kind.network?
      Netlink.attr(body, 29, parsed.bytes)
      Netlink.attr(body, 30, parsed.mask)
    end
    states = [] of State
    family_id = Netlink.family_id("pfctl")
    Netlink.request(family_id, Netlink::PFNL_CMD_GETSTATES, Netlink::NLM_F_DUMP, body.to_slice) do |attrs|
      states << State.from_attrs(attrs)
    end
    states
  end

  # Removes the states that match (`pfctl -k`): by source and destination
  # address (`from:`, `to:`, with an optional port), protocol, interface,
  # address family, the label of the rule that made them, or a state id.
  # `both_directions: true` also removes the states of the reply
  # direction (`pfctl -M`). Returns the number of states removed.
  def self.kill_states(from = nil, to = nil, from_port = nil, port = nil,
                       proto : String | Symbol | Int? = nil, interface : String? = nil,
                       family : Family? = nil, label : String? = nil, id : UInt64? = nil,
                       creator_id : UInt32? = nil, both_directions : Bool = false) : Int32
    state_kill("DIOCKILLSTATESNV", IOC::DIOCKILLSTATESNV, from, to, from_port, port, proto, interface,
      family, label, id, creator_id, both_directions)
  end

  # Removes all states (`pfctl -F states`), or those of one interface.
  # Returns the number of states removed.
  def self.clear_states(interface : String? = nil) : Int32
    state_kill("DIOCCLRSTATESNV", IOC::DIOCCLRSTATESNV, nil, nil, nil, nil, nil, interface,
      nil, nil, nil, nil, false)
  end

  private def self.state_kill(op, request, from, to, from_port, port, proto, interface, family, label, # ameba:disable Metrics/CyclomaticComplexity
                              id, creator_id, both) : Int32
    src = from.nil? ? Address.any : Address.parse(from.is_a?(Symbol | Address) ? from : from.to_s)
    dst = to.nil? ? Address.any : Address.parse(to.is_a?(Symbol | Address) ? to : to.to_s)
    proto_number = proto.nil? ? 0_u8 : protocol_number(proto)
    proto_name = proto_number == 17 ? "udp" : "tcp"
    sport = from_port.nil? ? Port::NONE : Port.parse(from_port, proto_name)
    dport = port.nil? ? Port::NONE : Port.parse(port, proto_name)
    af = family || [src.family, dst.family].find { |candidate| !candidate.unspec? } || Family::Unspec
    input = NVList::Builder.new
    begin
      input.nvlist("cmp") do |cmp|
        cmp.number("id", id || 0_u64)
        cmp.number("creatorid", (creator_id || 0_u32).to_u64)
        cmp.number("direction", 0_u64)
      end
      input.number("af", af.value.to_u64)
      input.number("proto", proto_number.to_u64)
      {"src" => {src, sport}, "dst" => {dst, dport}}.each do |key, (address, ports)|
        input.nvlist(key) do |child|
          child.nvlist("addr") { |wrap| address.positive.to_wrap_nv(wrap, af) }
          child.number_array("port", [Port.htons(ports.low), Port.htons(ports.high)])
          child.number("neg", (address.negated? ? 1 : 0).to_u64)
          child.number("port_op", ports.op.value.to_u64)
        end
      end
      PF.nv_string(input, "ifname", interface || "")
      PF.nv_string(input, "label", label || "")
      input.bool("kill_match", both)
      nv_ioctl(op, request, input) { |reply| (reply.read_number?("killed") || 0_u64).to_i32 }
    ensure
      input.close
    end
  end
end
