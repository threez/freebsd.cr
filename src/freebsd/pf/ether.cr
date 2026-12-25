module FreeBSD::PF
  # A MAC address match of an Ethernet rule: an address, an optional mask
  # (`/24` or `&ff:ff:ff:00:00:00`) and negation (`! …`).
  struct EtherAddress
    FULL = Bytes[0xff, 0xff, 0xff, 0xff, 0xff, 0xff]

    getter address : Bytes
    getter mask : Bytes
    getter? negated : Bool

    def initialize(@address : Bytes, @mask : Bytes = FULL.dup, @negated : Bool = false)
    end

    # Parses `"02:00:00:00:00:01"`, `"! 02:00:00:00:00:01"`,
    # `"02:00:00:00:00:00/24"` and `"02:00:00:00:00:00&ff:ff:ff:00:00:00"`.
    def self.parse(value : EtherAddress) : EtherAddress
      value
    end

    def self.parse(text : String) : EtherAddress
      spec = text.strip
      negated = spec.starts_with?('!')
      spec = spec.lchop('!').strip
      mask = FULL.dup
      if index = spec.index('/')
        bits = spec[index + 1..].to_i? || raise InvalidError.new("ether", "bad MAC mask in #{text.inspect}")
        raise InvalidError.new("ether", "MAC mask must be 0..48 bits, not #{bits}") unless 0 <= bits <= 48
        mask = Bytes.new(6) { |i| ((0xff_u16 << (8 - (bits - i * 8).clamp(0, 8))) & 0xff).to_u8 }
        spec = spec[0, index]
      elsif index = spec.index('&')
        mask = mac(spec[index + 1..], text)
        spec = spec[0, index]
      end
      new(mac(spec, text), mask, negated)
    end

    private def self.mac(text : String, original : String) : Bytes
      parts = text.strip.split(':')
      unless parts.size == 6 && parts.all? { |part| part.size.in?(1, 2) && part.to_u8?(16) }
        raise InvalidError.new("ether", "invalid MAC address #{original.inspect}")
      end
      Bytes.new(6) { |i| parts[i].to_u8(16) }
    end

    # As pfctl prints it (`print_eth_addr`).
    def to_s(io : IO) : Nil
      io << "! " if negated?
      @address.each_with_index do |byte, index|
        io << ':' if index > 0
        io << byte.to_s(16).rjust(2, '0')
      end
      # pfctl tests the mask bits least significant first within a byte.
      set = ->(bit : Int32) { @mask[bit // 8].bit(bit % 8) == 1 }
      bits = (0...48).find { |bit| !set.call(bit) } || 48
      return if bits == 48
      continuous = (bits...48).none? { |bit| set.call(bit) }
      if continuous
        io << '/' << bits
      else
        io << '&' << @mask.map(&.to_s(16).rjust(2, '0')).join(':')
      end
    end

    def ==(other : EtherAddress) : Bool
      @address == other.address && @mask == other.mask && @negated == other.negated?
    end

    def hash(hasher)
      {@address, @mask, @negated}.hash(hasher)
    end
  end

  # One layer-2 rule (`ether pass in on bridge0 proto 0x0806 …`): pf's
  # Ethernet filter, which runs before the IP rules, on bridges too.
  class EtherRule
    # `pass`, `block` or `match`.
    property action : Action = Action::Pass
    property direction : Direction = Direction::Both
    property? quick : Bool = false
    property interface : String? = nil
    property? interface_negated : Bool = false
    # Pass the frame straight to this bridge member (`bridge-to`).
    property bridge_to : String? = nil
    # The EtherType (`0x0800` IPv4, `0x0806` ARP, `0x86dd` IPv6); 0: any.
    property proto : UInt16 = 0_u16
    property from : EtherAddress? = nil
    property to : EtherAddress? = nil
    # Layer-3 addresses of IP frames (`l3 from … to …`): hosts, networks or
    # tables.
    property l3_from : Address = Address.any
    property l3_to : Address = Address.any
    property labels : Array(String) = [] of String
    property tag : String? = nil
    property tagged : String? = nil
    property? tagged_negated : Bool = false
    property ridentifier : UInt32 = 0_u32
    # Name of the Ethernet anchor this rule calls (anchor rules only).
    property anchor_call : String? = nil
    # Sends matching frames through a dummynet pipe or queue (`dnpipe 1`,
    # `dnqueue 1`); Ethernet rules have no reply pipe.
    property dummynet : DummynetTarget? = nil

    getter nr : UInt32 = 0_u32
    getter evaluations : UInt64 = 0_u64
    getter packets : {UInt64, UInt64} = {0_u64, 0_u64}
    getter bytes : {UInt64, UInt64} = {0_u64, 0_u64}

    def initialize(@action : Action = Action::Pass)
    end

    # :nodoc:
    def to_nv(builder : NVList::Builder) : Nil
      builder.string_array("labels", @labels) unless @labels.empty?
      builder.number("ridentifier", @ridentifier.to_u64)
      builder.number("nr", 0_u64)
      builder.bool("quick", @quick)
      PF.nv_string(builder, "ifname", @interface || "")
      builder.bool("ifnot", @interface_negated)
      builder.number("direction", @direction.value.to_u64)
      builder.number("proto", @proto.to_u64)
      {"src" => @from, "dst" => @to}.each do |key, mac|
        builder.nvlist(key) do |child|
          child.binary("addr", mac.try(&.address) || Bytes.new(6))
          child.bool("neg", mac.try(&.negated?) || false)
          child.binary("mask", mac.try(&.mask) || Bytes.new(6))
        end
      end
      family = l3_family
      {"ipsrc" => @l3_from, "ipdst" => @l3_to}.each do |key, address|
        builder.nvlist(key) do |child|
          child.nvlist("addr") { |wrap| address.positive.to_wrap_nv(wrap, family) }
          child.number_array("port", [0_u16, 0_u16])
          child.number("neg", (address.negated? ? 1 : 0).to_u64)
          child.number("port_op", 0_u64)
        end
      end
      if tagged = @tagged
        PF.nv_string(builder, "match_tagname", tagged)
        builder.bool("match_tag_not", @tagged_negated)
      end
      PF.nv_string(builder, "qname", "")
      PF.nv_string(builder, "tagname", @tag || "")
      PF.nv_string(builder, "bridge_to", @bridge_to || "")
      builder.number("dnpipe", (@dummynet.try(&.number) || 0_u16).to_u64)
      builder.number("dnflags", (@dummynet.try(&.flags) || 0_u32).to_u64)
      builder.number("action", @action.value.to_u64)
    end

    # :nodoc:
    def self.from_nv(pull : NVList::PullParser) : EtherRule
      rule = EtherRule.new(Action.from_value?((pull.read_number?("action") || 0_u64).to_u8!) || Action::Pass)
      rule.read_nv(pull)
      rule
    end

    protected def read_nv(pull : NVList::PullParser) : Nil
      num = ->(key : String) { pull.read_number?(key) || 0_u64 }
      text = ->(key : String) { pull.read_string?(key).presence }
      @nr = num.call("nr").to_u32!
      @quick = pull.read_bool?("quick") || false
      @interface = text.call("ifname")
      @interface_negated = pull.read_bool?("ifnot") || false
      @direction = Direction.from_value?(num.call("direction").to_u8!) || Direction::Both
      @proto = num.call("proto").to_u16!
      @from = EtherRule.mac_from_nv(pull.read_nvlist?("src"))
      @to = EtherRule.mac_from_nv(pull.read_nvlist?("dst"))
      family = l3_family
      @l3_from = EtherRule.l3_from_nv(pull.read_nvlist?("ipsrc"), family)
      @l3_to = EtherRule.l3_from_nv(pull.read_nvlist?("ipdst"), family)
      @labels = (pull.read_string_array?("labels") || [] of String).reject(&.empty?)
      @ridentifier = num.call("ridentifier").to_u32!
      @tag = text.call("tagname")
      @tagged = text.call("match_tagname")
      @tagged_negated = pull.read_bool?("match_tag_not") || false
      @bridge_to = text.call("bridge_to")
      @anchor_call = text.call("anchor_call")
      @dummynet = DummynetTarget.from_kernel(num.call("dnpipe").to_u16!, 0_u16, num.call("dnflags").to_u32!)
      @evaluations = num.call("evaluations")
      @packets = {num.call("packets-in"), num.call("packets-out")}
      @bytes = {num.call("bytes-in"), num.call("bytes-out")}
    end

    # :nodoc:
    def self.mac_from_nv(pull : NVList::PullParser?) : EtherAddress?
      return unless pull
      address = pull.read_binary?("addr") || return
      return if address.size != 6 || address.all?(&.zero?)
      mask = pull.read_binary?("mask").try(&.dup) || EtherAddress::FULL.dup
      EtherAddress.new(address.dup, mask, pull.read_bool?("neg") || false)
    end

    # :nodoc:
    def self.l3_from_nv(pull : NVList::PullParser?, family : Family) : Address
      return Address.any unless pull
      negated = (pull.read_number?("neg") || 0_u64) != 0
      pull.read_nvlist?("addr").try { |wrap| Address.from_wrap_nv(wrap, family, negated) } || Address.any
    end

    # The family of the layer-3 addresses, as pf derives it from `proto`.
    def l3_family : Family
      return Family::Inet if @proto == 0x0800
      return Family::Inet6 if @proto == 0x86dd
      [@l3_from.family, @l3_to.family].find { |family| !family.unspec? } || Family::Unspec
    end

    # The rule as `pfctl -se` prints it.
    def to_s(io : IO) : Nil # ameba:disable Metrics/CyclomaticComplexity
      io << "ether "
      if call = @anchor_call
        io << (call.starts_with?('_') ? "anchor" : "anchor \"#{call}\"")
      else
        io << (@action.block? ? "block" : @action.match? ? "match" : "pass")
      end
      io << " in" if @direction.in?
      io << " out" if @direction.out?
      io << " quick" if @quick
      if name = @interface
        io << (@interface_negated ? " on ! " : " on ") << name
      end
      @bridge_to.try { |bridge| io << " bridge-to " << bridge }
      io << " proto 0x" << @proto.to_s(16).rjust(4, '0') unless @proto.zero?
      @from.try { |mac| io << " from " << mac }
      @to.try { |mac| io << " to " << mac }
      io << " l3"
      if @l3_from.any_address? && !@l3_from.negated? && @l3_to.any_address? && !@l3_to.negated?
        io << " all"
      else
        io << " from "
        @l3_from.format(io, l3_family)
        io << " to "
        @l3_to.format(io, l3_family)
      end
      @labels.each { |label| io << " label \"" << label << '"' }
      io << " ridentifier " << @ridentifier unless @ridentifier.zero?
      @tag.try { |tag_name| io << " tag " << tag_name }
      if name = @tagged
        io << " !" if @tagged_negated
        io << " tagged " << name
      end
      @dummynet.try { |target| io << ' ' << target }
    end

    def inspect(io : IO) : Nil
      io << "#<FreeBSD::PF::EtherRule " << self << '>'
    end

    # Rules are equal when they would make the same kernel rule.
    def ==(other : EtherRule) : Bool
      fingerprint == other.fingerprint
    end

    # :nodoc:
    def fingerprint
      {@action, @direction, @quick, @interface, @interface_negated, @bridge_to, @proto, @from, @to,
       @l3_from, @l3_to, @labels, @tag, @tagged, @tagged_negated, @ridentifier, @anchor_call, @dummynet}
    end

    def hash(hasher)
      fingerprint.hash(hasher)
    end
  end

  # The Ethernet rules of `anchor` (`pfctl -a anchor -se`), with counters.
  def self.ether_rules(anchor : String = "", clear_counters : Bool = false) : Array(EtherRule)
    check_anchor!(anchor, allow_empty: true)
    input = NVList::Builder.new
    count = ticket = 0_u64
    begin
      PF.nv_string(input, "anchor", anchor)
      nv_ioctl("DIOCGETETHRULES", IOC::DIOCGETETHRULES, input) do |reply|
        count = reply.read_number?("nr") || 0_u64
        ticket = reply.read_number?("ticket") || 0_u64
      end
    rescue ex : NotFoundError
      return [] of EtherRule if anchor.empty?
      raise NotFoundError.new("DIOCGETETHRULES", "no anchor #{anchor.inspect}", ex.errno)
    ensure
      input.close
    end
    Array(EtherRule).new(count) do |index|
      request = NVList::Builder.new
      begin
        PF.nv_string(request, "anchor", anchor)
        request.number("ticket", ticket)
        request.number("nr", index.to_u64)
        request.bool("clear", true) if clear_counters
        nv_ioctl("DIOCGETETHRULE", IOC::DIOCGETETHRULE, request) { |reply| EtherRule.from_nv(reply) }
      ensure
        request.close
      end
    end
  end

  # The Ethernet anchors directly below *anchor* (names, not paths). They are
  # a tree of their own next to `PF.anchors`; loading an anchor creates it in
  # both when it has Ethernet rules. Raises `NotFoundError` if *anchor*
  # does not exist.
  def self.ether_anchors(anchor : String = "") : Array(String)
    check_anchor!(anchor, allow_empty: true)
    count = 0_u64
    ether_ruleset("DIOCGETETHRULESETS", IOC::DIOCGETETHRULESETS, anchor) do |reply|
      count = reply.read_number?("nr") || 0_u64
    end
    Array(String).new(count) do |index|
      name = ""
      ether_ruleset("DIOCGETETHRULESET", IOC::DIOCGETETHRULESET, anchor, index.to_u64) do |reply|
        name = reply.read_string?("name") || ""
      end
      name
    end
  end

  private def self.ether_ruleset(op : String, request : UInt64, anchor : String, index : UInt64? = nil, & : NVList::PullParser ->) : Nil
    input = NVList::Builder.new
    begin
      PF.nv_string(input, "path", anchor)
      input.number("nr", index) if index
      nv_ioctl(op, request, input) { |reply| yield reply }
    rescue ex : NotFoundError
      raise NotFoundError.new(op, "no Ethernet anchor #{anchor.inspect}", ex.errno)
    ensure
      input.close
    end
  end

  # :nodoc:
  # Ethernet rules as `PF.load` takes them (`ether pass in on bridge0 …`).
  module EtherDSL
    # `ether pass|block|match [in|out] …`: a layer-2 rule. Options: `on`
    # (`"!em0"` negates), `quick`, `proto` (EtherType number, or `:ip`,
    # `:ip6`, `:arp`), `from`/`to` (MAC addresses with optional mask),
    # `l3_from`/`l3_to` (IP hosts, networks or `<table>`), `tag`, `tagged`,
    # `label`, `bridge_to`, `ridentifier`, `dnpipe` / `dnqueue` (a dummynet
    # pipe or queue number).
    def ether(action : Symbol, direction : Symbol? = nil, *, on : String? = nil, quick : Bool = false, # ameba:disable Metrics/CyclomaticComplexity
              proto : Int | Symbol? = nil, from : String? = nil, to : String? = nil,
              l3_from = nil, l3_to = nil, tag : String? = nil, tagged : String? = nil,
              label : String | Array(String)? = nil, bridge_to : String? = nil, ridentifier : Int = 0,
              dnpipe : Int? = nil, dnqueue : Int? = nil) : Nil
      rule = EtherRule.new
      title = "ether #{action}"
      rule.action = case action
                    when :pass  then Action::Pass
                    when :block then Action::Block
                    when :match then Action::Match
                    else
                      problems << "#{title}: an Ethernet rule passes, blocks or matches"
                      Action::Pass
                    end
      rule.direction = case direction
                       when nil, :both then Direction::Both
                       when :in        then Direction::In
                       when :out       then Direction::Out
                       else
                         problems << "#{title}: direction must be :in or :out"
                         Direction::Both
                       end
      rule.quick = quick
      if name = on
        rule.interface_negated = name.starts_with?('!')
        rule.interface = name.lchop('!').strip
      end
      rule.proto = case proto
                   when nil  then 0_u16
                   when :ip  then 0x0800_u16
                   when :ip6 then 0x86dd_u16
                   when :arp then 0x0806_u16
                   when Int  then proto.to_u16
                   else
                     problems << "#{title}: unknown proto #{proto.inspect} (an EtherType, :ip, :ip6 or :arp)"
                     0_u16
                   end
      begin
        rule.from = from.try { |mac| EtherAddress.parse(mac) }
        rule.to = to.try { |mac| EtherAddress.parse(mac) }
        rule.l3_from = l3_from.nil? ? Address.any : Address.parse(l3_from.is_a?(Symbol | Address) ? l3_from : l3_from.to_s)
        rule.l3_to = l3_to.nil? ? Address.any : Address.parse(l3_to.is_a?(Symbol | Address) ? l3_to : l3_to.to_s)
      rescue ex : InvalidError | ArgumentError
        problems << "#{title}: #{ex.message}"
      end
      {rule.l3_from, rule.l3_to}.each do |address|
        unless address.kind.network? || address.kind.table?
          problems << "#{title}: l3 addresses must be hosts, networks or tables"
        end
      end
      rule.tag = tag
      if name = tagged
        rule.tagged_negated = name.starts_with?('!')
        rule.tagged = name.lchop('!').strip
      end
      rule.labels = label.is_a?(String) ? [label] : (label || [] of String)
      rule.bridge_to = bridge_to
      rule.ridentifier = ridentifier.to_u32
      if dnpipe && dnqueue
        problems << "#{title}: give dnpipe or dnqueue, not both"
      elsif number = dnpipe || dnqueue
        if 1 <= number <= 65535
          rule.dummynet = dnqueue ? DummynetTarget.queue(number) : DummynetTarget.pipe(number)
        else
          problems << "#{title}: dummynet numbers must be 1..65535"
        end
      end
      ether_rules << rule
    end

    # `ether anchor "name" [in|out] …`: evaluates the Ethernet rules of the
    # named anchor (load them with `PF.load(anchor: "this/name")`, or inline
    # with a block) for the frames that match. `"name/*"` evaluates the
    # anchors below it. The IP rules of the same anchor are called by
    # `anchor`, not by this.
    def ether_anchor(name : String, direction : Symbol? = nil, *, on : String? = nil, quick : Bool = false,
                     proto : Int | Symbol? = nil, from : String? = nil, to : String? = nil,
                     l3_from = nil, l3_to = nil) : Nil
      if reason = PF.anchor_problem(name, wildcard: true)
        problems << "ether anchor: bad name #{name.inspect} (#{reason})"
        return
      end
      ether(:pass, direction, on: on, quick: quick, proto: proto, from: from, to: to, l3_from: l3_from, l3_to: l3_to)
      ether_rules.last.anchor_call = name
    end

    # :ditto:
    def ether_anchor(name : String, direction : Symbol? = nil, *, on : String? = nil, quick : Bool = false,
                     proto : Int | Symbol? = nil, from : String? = nil, to : String? = nil,
                     l3_from = nil, l3_to = nil, &) : Nil
      ether_anchor(name, direction, on: on, quick: quick, proto: proto, from: from, to: to, l3_from: l3_from, l3_to: l3_to)
      inline(name) { |definition| with definition yield definition }
    end
  end

  class Definition
    include EtherDSL

    # Layer-2 rules (`ether …`), loaded with the rest.
    getter ether_rules = [] of EtherRule
  end
end
