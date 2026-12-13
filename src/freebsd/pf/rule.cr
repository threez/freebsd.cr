module FreeBSD::PF
  # What a rule does (`pf_rule.action`).
  enum Action : UInt8
    Pass    =  0
    Block   =  1
    Scrub   =  2
    NoScrub =  3
    Nat     =  4
    NoNat   =  5
    Binat   =  6
    NoBinat =  7
    Rdr     =  8
    NoRdr   =  9
    Match   = 12

    # The rule set (`PF_RULESET_*`) rules with this action live in.
    def ruleset : Ruleset
      case self
      when .scrub?, .no_scrub? then Ruleset::Scrub
      when .nat?, .no_nat?     then Ruleset::Nat
      when .binat?, .no_binat? then Ruleset::Binat
      when .rdr?, .no_rdr?     then Ruleset::Rdr
      else                          Ruleset::Filter
      end
    end

    # True for nat, rdr and binat (and their `no` forms).
    def translation? : Bool
      nat? || no_nat? || rdr? || no_rdr? || binat? || no_binat?
    end
  end

  # The rule sets of an anchor, in the order pf evaluates them.
  enum Ruleset : UInt8
    Scrub  = 0
    Filter = 1
    Nat    = 2
    Binat  = 3
    Rdr    = 4

    # An action whose rule set this is (the kernel selects rule sets by
    # action).
    def action : Action
      case self
      in .scrub?  then Action::Scrub
      in .filter? then Action::Pass
      in .nat?    then Action::Nat
      in .binat?  then Action::Binat
      in .rdr?    then Action::Rdr
      end
    end
  end

  enum Direction : UInt8
    Both = 0
    In   = 1
    Out  = 2
  end

  # `no state`, `keep state`, `modulate state`, `synproxy state`.
  enum StateMode : UInt8
    None     = 0
    Keep     = 1
    Modulate = 2
    Synproxy = 3
  end

  # How a `block` rule answers (`block drop`, `block return`, …).
  enum BlockPolicy
    Drop
    Return     # TCP RST for TCP, ICMP unreachable for the rest
    ReturnRst  # TCP RST
    ReturnIcmp # ICMP unreachable
  end

  # `route-to`, `reply-to`, `dup-to`.
  enum RouteType : UInt8
    None    = 0
    RouteTo = 2
    DupTo   = 3
    ReplyTo = 4
  end

  # How a translation or route pool picks an address.
  enum PoolType : UInt8
    None       = 0
    Bitmask    = 1
    Random     = 2
    SourceHash = 3
    RoundRobin = 4
  end

  # `source-track`.
  enum SourceTrack
    None
    Global
    Rule
  end

  # One address of a pool: the target of nat/rdr/binat, or a route-to
  # target (`(em1 192.0.2.1)`, `em1`).
  struct PoolAddress
    getter address : Address
    # The outgoing interface of a route-to target.
    getter interface : String?

    def initialize(@address : Address, @interface : String? = nil)
    end

    # Parses `"192.0.2.1"`, `"(em0)"`, `"<table>"`, or for route targets
    # `"(em1 192.0.2.1)"` and a bare `"em1"`.
    def self.parse(value : PoolAddress, route : Bool = false) : PoolAddress
      value
    end

    def self.parse(value, route : Bool = false) : PoolAddress
      text = value.to_s.strip
      if route
        if match = text.match(/\A\(\s*([A-Za-z][A-Za-z0-9_.\-]*)\s+(\S+?)\s*\)\z/)
          return new(Address.parse(match[2]), match[1])
        end
        if text =~ /\A[A-Za-z][A-Za-z0-9_.\-]*\z/
          return new(Address.any, text)
        end
      end
      new(Address.parse(value.is_a?(Symbol | Address) ? value : text))
    end

    def to_s(io : IO) : Nil
      format(io)
    end

    def format(io : IO, family : Family = Family::Unspec, route : Bool = false) : Nil
      if route
        if @address.any_address?
          io << @interface
        else
          io << '(' << @interface << ' '
          @address.format(io, family)
          io << ')'
        end
      else
        @address.format(io, family)
      end
    end
  end

  # The address pool of a rule (`pf_kpool`): the nat/rdr/binat target or the
  # route-to targets, with the pool options.
  class Pool
    property addresses : Array(PoolAddress) = [] of PoolAddress
    property type : PoolType = PoolType::None
    property? sticky_address : Bool = false
    # nat: source port range (default 50001:65535, 0:0 for static-port);
    # rdr: target port (and range end).
    property proxy_port : {UInt16, UInt16} = {0_u16, 0_u16}
    # source-hash key.
    property key : Bytes = Bytes.new(16)

    def empty? : Bool
      @addresses.empty?
    end

    # :nodoc:
    def opts : UInt8
      value = @type.value
      value |= K::PF_POOL_STICKYADDR if @sticky_address
      value.to_u8
    end

    # :nodoc:
    def to_nv(builder : NVList::Builder) : Nil
      builder.binary("key", @key)
      builder.number("tblidx", 0_u64)
      builder.number_array("proxy_port", [@proxy_port[0], @proxy_port[1]])
      builder.number("opts", opts.to_u64)
    end

    # :nodoc:
    def self.from_nv(pull : NVList::PullParser) : Pool
      pool = Pool.new
      pool.key = pull.read_binary?("key") || Bytes.new(16)
      ports = pull.read_number_array?("proxy_port") || [0_u64, 0_u64]
      pool.proxy_port = {ports[0]?.try(&.to_u16!) || 0_u16, ports[1]?.try(&.to_u16!) || 0_u16}
      opts = (pull.read_number?("opts") || 0_u64).to_u8
      pool.type = PoolType.from_value?(opts & K::PF_POOL_TYPEMASK) || PoolType::None
      pool.sticky_address = opts & K::PF_POOL_STICKYADDR != 0
      pool
    end

    def ==(other : Pool) : Bool
      @addresses.map(&.address) == other.addresses.map(&.address) &&
        @addresses.map(&.interface) == other.addresses.map(&.interface) &&
        @type == other.type && @sticky_address == other.sticky_address? &&
        @proxy_port == other.proxy_port
    end
  end

  # One kernel rule. Build them with the DSL (`PF.load`, `PF.rules`) and
  # get them back from the kernel with `PF.rules`; `#to_s` prints a rule the
  # way `pfctl -sr` does.
  class Rule
    property action : Action = Action::Pass
    property direction : Direction = Direction::Both
    property? quick : Bool = false
    property? log : Bool = false
    # `log (all)`: log every packet of the state, not only the first.
    property? log_all : Bool = false
    # `log (to pflogN)`.
    property log_interface : UInt8 = 0_u8
    property interface : String? = nil
    property? interface_negated : Bool = false
    property family : Family = Family::Unspec
    # IP protocol number (0: any).
    property proto : UInt8 = 0_u8
    property from : Address = Address.any
    property from_port : Port = Port::NONE
    property to : Address = Address.any
    property to_port : Port = Port::NONE
    # TCP flags that must be set, out of `tcp_flagset` (`flags S/SA`).
    property tcp_flags : UInt8 = 0_u8
    property tcp_flagset : UInt8 = 0_u8
    property state : StateMode = StateMode::None
    property block_policy : BlockPolicy = BlockPolicy::Drop
    property return_ttl : UInt8 = 0_u8
    property return_icmp : UInt16 = 0_u16
    property return_icmp6 : UInt16 = 0_u16
    property max_states : UInt32 = 0_u32
    property max_src_nodes : UInt32 = 0_u32
    property max_src_states : UInt32 = 0_u32
    property max_src_conn : UInt32 = 0_u32
    # `max-src-conn-rate limit/seconds`.
    property max_src_conn_rate : {UInt32, UInt32} = {0_u32, 0_u32}
    property overload_table : String? = nil
    property? overload_flush : Bool = false
    property? overload_flush_global : Bool = false
    property source_track : SourceTrack = SourceTrack::None
    property? sloppy : Bool = false
    property? if_bound : Bool = false
    property? no_sync : Bool = false
    # Per-rule state timeouts, by kernel index (see `Timeout`).
    property timeouts : Array(UInt32) = Array(UInt32).new(LibPF::PFTM_MAX, 0_u32)
    property labels : Array(String) = [] of String
    property tag : String? = nil
    property tagged : String? = nil
    property? tagged_negated : Bool = false
    # `prio 0..7` (nil: unset).
    property prio : UInt8? = nil
    # `set prio (a, b)` (nil: unset).
    property set_prio : {UInt8, UInt8}? = nil
    # Routing table (`rtable N`), -1 for none.
    property rtable : Int32 = -1
    # Probability as the kernel stores it (fraction of 2**32).
    property probability : UInt32 = 0_u32
    property? allow_opts : Bool = false
    # `nat pass` / `rdr pass`: translated packets skip the filter rules.
    property? pass_through : Bool = false
    property route : RouteType = RouteType::None
    # nat/rdr/binat target or route-to targets.
    property pool : Pool = Pool.new
    # Name of the anchor this rule calls (anchor rules only).
    property anchor_call : String? = nil

    # Rule number in its rule set (from the kernel).
    getter nr : UInt32 = 0_u32
    # Counters (from the kernel).
    getter evaluations : UInt64 = 0_u64
    getter packets : {UInt64, UInt64} = {0_u64, 0_u64}
    getter bytes : {UInt64, UInt64} = {0_u64, 0_u64}
    getter states_current : UInt64 = 0_u64
    getter states_total : UInt64 = 0_u64
    getter source_nodes : UInt64 = 0_u64

    def initialize(@action : Action = Action::Pass)
    end

    def ruleset : Ruleset
      @action.ruleset
    end

    def anchor? : Bool
      !@anchor_call.nil?
    end

    # The protocol name for port lookups and printing.
    def proto_name : String?
      PF.protocol_name(@proto)
    end

    # pf's `rule_flag` bits.
    def rule_flag : UInt32
      flag = 0_u32
      if @action.block?
        flag |= case @block_policy
                in .drop?        then 0
                in .return?      then K::PFRULE_RETURN
                in .return_rst?  then K::PFRULE_RETURNRST
                in .return_icmp? then K::PFRULE_RETURNICMP
                end
      end
      flag |= K::PFRULE_NOSYNC if @no_sync
      unless @source_track.none?
        flag |= K::PFRULE_SRCTRACK
        flag |= K::PFRULE_RULESRCTRACK if @source_track.rule?
      end
      flag |= K::PFRULE_IFBOUND if @if_bound
      flag |= K::PFRULE_STATESLOPPY if @sloppy
      flag
    end

    # :nodoc:
    def rule_flag=(flag : UInt32) : Nil
      @block_policy = if flag & K::PFRULE_RETURN != 0
                        BlockPolicy::Return
                      elsif flag & K::PFRULE_RETURNRST != 0
                        BlockPolicy::ReturnRst
                      elsif flag & K::PFRULE_RETURNICMP != 0
                        BlockPolicy::ReturnIcmp
                      else
                        BlockPolicy::Drop
                      end
      @no_sync = flag & K::PFRULE_NOSYNC != 0
      @source_track = if flag & K::PFRULE_SRCTRACK == 0
                        SourceTrack::None
                      elsif flag & K::PFRULE_RULESRCTRACK != 0
                        SourceTrack::Rule
                      else
                        SourceTrack::Global
                      end
      @if_bound = flag & K::PFRULE_IFBOUND != 0
      @sloppy = flag & K::PFRULE_STATESLOPPY != 0
    end

    # :nodoc:
    # The kernel's `pf_rule` nvlist (`DIOCADDRULENV`).
    def to_nv(builder : NVList::Builder) : Nil # ameba:disable Metrics/CyclomaticComplexity
      builder.number("nr", 0_u64)
      builder.nvlist("src") { |child| rule_addr_nv(child, @from, @from_port) }
      builder.nvlist("dst") { |child| rule_addr_nv(child, @to, @to_port) }
      builder.string_array("labels", @labels) unless @labels.empty?
      builder.string("ifname", @interface || "")
      builder.string("qname", "")
      builder.string("pqname", "")
      builder.string("tagname", @tag || "")
      builder.string("match_tagname", @tagged || "")
      builder.string("overload_tblname", @overload_table || "")
      builder.nvlist("rpool") { |child| @pool.to_nv(child) }
      builder.number("os_fingerprint", 0_u64)
      builder.number("rtableid", @rtable.to_i64.to_u64!)
      builder.number_array("timeout", @timeouts)
      builder.number("max_states", @max_states.to_u64)
      builder.number("max_src_nodes", @max_src_nodes.to_u64)
      builder.number("max_src_states", @max_src_states.to_u64)
      builder.number("max_src_conn", @max_src_conn.to_u64)
      builder.number("max_src_conn_rate.limit", @max_src_conn_rate[0].to_u64)
      builder.number("max_src_conn_rate.seconds", @max_src_conn_rate[1].to_u64)
      builder.number("prob", @probability.to_u64)
      builder.number("cuid", 0_u64)
      builder.number("cpid", 0_u64)
      builder.number("return_icmp", @return_icmp.to_u64)
      builder.number("return_icmp6", @return_icmp6.to_u64)
      builder.number("max_mss", 0_u64)
      builder.number("scrub_flags", (@set_prio ? K::PFSTATE_SETPRIO : 0).to_u64)
      builder.nvlist("uid") { |child| ugid_nv(child) }
      # The kernel decodes the gid nvlist with its uid decoder, which reads
      # the key "uid".
      builder.nvlist("gid") { |child| ugid_nv(child) }
      builder.number("rule_flag", rule_flag.to_u64)
      builder.number("action", @action.value.to_u64)
      builder.number("direction", @direction.value.to_u64)
      log = 0_u8
      log |= K::PF_LOG if @log
      log |= K::PF_LOG_ALL if @log && @log_all
      builder.number("log", log.to_u64)
      builder.number("logif", (@log ? @log_interface : 0_u8).to_u64)
      builder.number("quick", (@quick ? 1 : 0).to_u64)
      builder.number("ifnot", (@interface_negated ? 1 : 0).to_u64)
      builder.number("match_tag_not", (@tagged_negated ? 1 : 0).to_u64)
      builder.number("natpass", (@pass_through ? 1 : 0).to_u64)
      builder.number("keep_state", @state.value.to_u64)
      builder.number("af", @family.value.to_u64)
      builder.number("proto", @proto.to_u64)
      builder.number("type", 0_u64)
      builder.number("code", 0_u64)
      builder.number("flags", @tcp_flags.to_u64)
      builder.number("flagset", @tcp_flagset.to_u64)
      builder.number("min_ttl", 0_u64)
      builder.number("allow_opts", (@allow_opts ? 1 : 0).to_u64)
      builder.number("rt", @route.value.to_u64)
      builder.number("return_ttl", @return_ttl.to_u64)
      builder.number("tos", 0_u64)
      builder.number("set_tos", 0_u64)
      flush = 0_u8
      flush |= K::PF_FLUSH if @overload_flush
      flush |= K::PF_FLUSH_GLOBAL if @overload_flush_global
      builder.number("flush", flush.to_u64)
      builder.number("prio", prio_value.to_u64)
      prios = @set_prio || {0_u8, 0_u8}
      builder.number_array("set_prio", [prios[0], prios[1]])
    end

    private def prio_value : UInt8
      prio = @prio
      return 0_u8 if prio.nil?
      prio.zero? ? K::PF_PRIO_ZERO.to_u8 : prio
    end

    private def rule_addr_nv(builder : NVList::Builder, address : Address, port : Port) : Nil
      builder.nvlist("addr") { |child| address.positive.to_wrap_nv(child, @family) }
      builder.number_array("port", [Port.htons(port.low), Port.htons(port.high)])
      builder.number("neg", (address.negated? ? 1 : 0).to_u64)
      builder.number("port_op", port.op.value.to_u64)
    end

    private def ugid_nv(builder : NVList::Builder) : Nil
      builder.number_array("uid", [0, 0])
      builder.number("op", 0_u64)
    end

    # :nodoc:
    # Decodes the kernel's `pf_rule` nvlist (`DIOCGETRULENV`).
    def self.from_nv(pull : NVList::PullParser, anchor_call : String? = nil) : Rule
      rule = Rule.new(Action.from_value?((pull.read_number?("action") || 0_u64).to_u8) || Action::Pass)
      rule.read_nv(pull)
      rule.anchor_call = anchor_call unless anchor_call.nil? || anchor_call.empty?
      rule
    end

    protected def read_nv(pull : NVList::PullParser) : Nil # ameba:disable Metrics/CyclomaticComplexity
      num = ->(key : String) { pull.read_number?(key) || 0_u64 }
      @nr = num.call("nr").to_u32!
      @direction = Direction.from_value?(num.call("direction").to_u8!) || Direction::Both
      @quick = num.call("quick") != 0
      log = num.call("log").to_u8!
      @log = log & K::PF_LOG != 0
      @log_all = log & K::PF_LOG_ALL != 0
      @log_interface = num.call("logif").to_u8!
      ifname = pull.read_string?("ifname") || ""
      @interface = ifname.empty? ? nil : ifname
      @interface_negated = num.call("ifnot") != 0
      @family = Family.from_value?(num.call("af").to_u8!) || Family::Unspec
      @proto = num.call("proto").to_u8!
      @from, @from_port = Rule.rule_addr_from_nv(pull.read_nvlist?("src"), @family)
      @to, @to_port = Rule.rule_addr_from_nv(pull.read_nvlist?("dst"), @family)
      @tcp_flags = num.call("flags").to_u8!
      @tcp_flagset = num.call("flagset").to_u8!
      @state = StateMode.from_value?(num.call("keep_state").to_u8!) || StateMode::None
      self.rule_flag = num.call("rule_flag").to_u32!
      @return_ttl = num.call("return_ttl").to_u8!
      @return_icmp = num.call("return_icmp").to_u16!
      @return_icmp6 = num.call("return_icmp6").to_u16!
      @max_states = num.call("max_states").to_u32!
      @max_src_nodes = num.call("max_src_nodes").to_u32!
      @max_src_states = num.call("max_src_states").to_u32!
      @max_src_conn = num.call("max_src_conn").to_u32!
      @max_src_conn_rate = {num.call("max_src_conn_rate.limit").to_u32!, num.call("max_src_conn_rate.seconds").to_u32!}
      table = pull.read_string?("overload_tblname") || ""
      @overload_table = table.empty? ? nil : table
      flush = num.call("flush").to_u8!
      @overload_flush = flush & K::PF_FLUSH != 0
      @overload_flush_global = flush & K::PF_FLUSH_GLOBAL != 0
      if timeouts = pull.read_number_array?("timeout")
        @timeouts = Array(UInt32).new(LibPF::PFTM_MAX) { |i| timeouts[i]?.try(&.to_u32!) || 0_u32 }
      end
      label = pull.read_string?("label") || ""
      @labels = pull.read_string_array?("labels") || (label.empty? ? [] of String : [label])
      @labels.reject!(&.empty?)
      tag = pull.read_string?("tagname") || ""
      @tag = tag.empty? ? nil : tag
      tagged = pull.read_string?("match_tagname") || ""
      @tagged = tagged.empty? ? nil : tagged
      @tagged_negated = num.call("match_tag_not") != 0
      prio = num.call("prio").to_u8!
      @prio = prio.zero? ? nil : (prio == K::PF_PRIO_ZERO ? 0_u8 : prio)
      if num.call("scrub_flags") & K::PFSTATE_SETPRIO != 0
        prios = pull.read_number_array?("set_prio") || [0_u64, 0_u64]
        @set_prio = {prios[0]?.try(&.to_u8!) || 0_u8, prios[1]?.try(&.to_u8!) || 0_u8}
      end
      @rtable = num.call("rtableid").to_i64!.to_i32!
      @probability = num.call("prob").to_u32!
      @allow_opts = num.call("allow_opts") != 0
      @pass_through = num.call("natpass") != 0
      @route = RouteType.from_value?(num.call("rt").to_u8!) || RouteType::None
      @pool = pull.read_nvlist?("rpool").try { |child| Pool.from_nv(child) } || Pool.new
      @evaluations = num.call("evaluations")
      packets = pull.read_number_array?("packets") || [0_u64, 0_u64]
      bytes = pull.read_number_array?("bytes") || [0_u64, 0_u64]
      @packets = {packets[0]? || 0_u64, packets[1]? || 0_u64}
      @bytes = {bytes[0]? || 0_u64, bytes[1]? || 0_u64}
      @states_current = num.call("states_cur")
      @states_total = num.call("states_tot")
      @source_nodes = num.call("src_nodes")
    end

    # :nodoc:
    def self.rule_addr_from_nv(pull : NVList::PullParser?, family : Family) : {Address, Port}
      return {Address.any, Port::NONE} unless pull
      negated = (pull.read_number?("neg") || 0_u64) != 0
      address = pull.read_nvlist?("addr").try { |wrap| Address.from_wrap_nv(wrap, family, negated) } || Address.any
      ports = pull.read_number_array?("port") || [0_u64, 0_u64]
      op = Port::Op.from_value?((pull.read_number?("port_op") || 0_u64).to_u8!) || Port::Op::None
      port = Port.new(op, Port.ntohs((ports[0]? || 0_u64).to_u16!), Port.ntohs((ports[1]? || 0_u64).to_u16!))
      {address, port}
    end

    # :nodoc:
    def counters_from(other : Rule) : Nil
      @nr = other.nr
      @evaluations = other.evaluations
      @packets = other.packets
      @bytes = other.bytes
      @states_current = other.states_current
      @states_total = other.states_total
      @source_nodes = other.source_nodes
    end

    # The rule as `pfctl -sr` prints it. `numeric: true` prints port
    # numbers instead of service names (`pfctl -n`).
    def to_s(io : IO) : Nil
      RuleFormatter.new(self, false).print(io)
    end

    def to_s(numeric : Bool) : String
      String.build { |io| RuleFormatter.new(self, numeric).print(io) }
    end

    def inspect(io : IO) : Nil
      io << "#<FreeBSD::PF::Rule " << to_s << '>'
    end

    # Rules are equal when they would make the same kernel rule (counters
    # and the rule number are ignored).
    def ==(other : Rule) : Bool
      fingerprint == other.fingerprint
    end

    # :nodoc:
    def fingerprint
      {@action, @direction, @quick, @log, @log_all, @log_interface, @interface, @interface_negated,
       @family, @proto, @from, @from_port, @to, @to_port, @tcp_flags, @tcp_flagset, @state,
       rule_flag, @return_ttl, @return_icmp, @return_icmp6, @max_states, @max_src_nodes,
       @max_src_states, @max_src_conn, @max_src_conn_rate, @overload_table, @overload_flush,
       @overload_flush_global, @timeouts, @labels.first?, @tag, @tagged, @tagged_negated, @prio,
       @set_prio, @rtable, @probability, @allow_opts, @pass_through, @route,
       @pool.addresses.map(&.address), @pool.addresses.map(&.interface), @pool.type,
       @pool.sticky_address?, @pool.proxy_port, @anchor_call}
    end

    def hash(hasher)
      fingerprint.hash(hasher)
    end
  end
end
