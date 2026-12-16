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
    # `nat-to` of a filter rule (and the `from` pool of `af-to`).
    property nat_pool : Pool = Pool.new
    # `rdr-to` of a filter rule (and the `to` pool of `af-to`).
    property rdr_pool : Pool = Pool.new
    # `af-to`: the family packets are translated to (Unspec: none).
    property af_to : Family = Family::Unspec
    # Name of the anchor this rule calls (anchor rules only).
    property anchor_call : String? = nil
    # Sends matching packets through a dummynet pipe or queue (`dnpipe 1`,
    # `dnqueue (1, 2)`; see `FreeBSD::Dummynet`).
    property dummynet : DummynetTarget? = nil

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
      flag |= K::PFRULE_AFTO unless @af_to.unspec?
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

    private def prio_value : UInt8
      prio = @prio
      return 0_u8 if prio.nil?
      prio.zero? ? K::PF_PRIO_ZERO.to_u8 : prio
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
       @pool.sticky_address?, @pool.proxy_port, @anchor_call, @af_to, pool_print(@nat_pool), pool_print(@rdr_pool), @dummynet}
    end

    private def pool_print(pool : Pool)
      {pool.addresses.map(&.address), pool.addresses.map(&.interface), pool.type, pool.sticky_address?, pool.proxy_port}
    end

    def hash(hasher)
      fingerprint.hash(hasher)
    end
  end
end
