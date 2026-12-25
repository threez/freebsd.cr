module FreeBSD::PF
  # One pf.conf rule line being built. Every option is a method, so it can
  # be given as a keyword (`pass :in, proto: :tcp, port: 22`) or in a
  # block (`pass(:in) { proto :tcp; port 22 }`). Lists (`on: ["em0", "em1"]`,
  # `port: [80, 443]`) expand into one kernel rule per combination, as
  # pfctl expands `{ … }`.
  #
  # The defaults are pfctl's: a `pass` keeps state and checks the TCP flags
  # `S/SA`; a `block` drops; no direction means both; a `nat` rule without
  # ports picks source ports from 50001:65535.
  class RuleSpec
    @kind : Action
    @interfaces = [] of {String, Bool}
    @protos = [] of UInt8
    @from = [] of Address
    @to = [] of Address
    @from_ports = [] of Port
    @to_ports = [] of Port
    @direction_set = false
    @flags_set = false
    @state_set = false
    @target = [] of PoolAddress
    @target_port : Port? = nil
    # nat-to / rdr-to of filter rules (and af-to's from / to)
    @nat_target = [] of PoolAddress
    @rdr_target = [] of PoolAddress
    # binat-to of filter rules
    @binat_target = [] of PoolAddress
    @nat_port : Port? = nil
    @rdr_port : Port? = nil
    @af_to : Family = Family::Unspec
    @routes = [] of PoolAddress
    @static_port = false
    @problems = [] of String

    # :nodoc:
    getter rule : Rule

    def initialize(@kind : Action, @label : String)
      @rule = Rule.new(@kind)
    end

    # Applies keyword options (each calls the method of the same name).
    def apply(**options : **T) : self forall T
      {% for key in T.keys %}
        {% if key.id == "family" || key.id == "af" %}
          self.family(options[{{ key.symbolize }}])
        {% else %}
          self.{{ key.id }}(options[{{ key.symbolize }}])
        {% end %}
      {% end %}
      self
    end

    private def problem(text : String) : Nil
      @problems << "#{@label}: #{text}"
    end

    private def capture(& : -> T) : T? forall T
      yield
    rescue ex : ArgumentError | InvalidError
      problem(ex.message || "invalid value")
      nil
    end

    # --- what and where -----------------------------------------------------

    # `in`, `out` or both (`nil`, `:both`).
    def direction(value : Symbol | Direction?) : Nil
      @direction_set = !value.nil?
      @rule.direction = case value
                        when Direction then value
                        when :in       then Direction::In
                        when :out      then Direction::Out
                        when nil, :both, :inout
                          @direction_set = false
                          Direction::Both
                        else
                          problem("unknown direction #{value.inspect} (use :in or :out)")
                          Direction::Both
                        end
    end

    def quick(value : Bool = true) : Nil
      @rule.quick = value
    end

    # `log`, `log (all)` (`log :all`), `log (to pflog1)` (`log to: 1`).
    def log(value : Bool | Symbol = true, to : Int? = nil) : Nil
      @rule.log = value != false
      @rule.log_all = value == :all
      @rule.log_interface = to.to_u8 if to
    end

    # `on em0`, `on ! em0` (`"!em0"`), or a list.
    def on(value : String | Symbol | Array) : Nil
      list = value.is_a?(Array) ? value : [value]
      list.each do |entry|
        name = entry.to_s.strip
        negated = name.starts_with?('!')
        name = name.lchop('!').strip
        if name.empty? || name.bytesize >= LibPF::IFNAMSIZ || name.includes?('\0')
          problem("bad interface #{entry.inspect}")
        else
          @interfaces << {name, negated}
        end
      end
    end

    # `inet` / `inet6`.
    def family(value : Symbol | Family?) : Nil
      @rule.family = case value
                     when Family then value
                     when :inet  then Family::Inet
                     when :inet6 then Family::Inet6
                     when nil    then Family::Unspec
                     else
                       problem("unknown family #{value.inspect} (use :inet or :inet6)")
                       Family::Unspec
                     end
    end

    def inet : Nil
      family(:inet)
    end

    def inet6 : Nil
      family(:inet6)
    end

    # `proto tcp`, a number, or a list.
    def proto(value : String | Symbol | Int | Array) : Nil
      list = value.is_a?(Array) ? value : [value]
      list.each { |entry| capture { @protos << PF.protocol_number(entry) } }
    end

    # Source address(es); `port:` adds a source port.
    def from(value, port = nil) : Nil
      addresses(value).each { |address| @from << address }
      from_port(port) unless port.nil?
    end

    # Destination address(es); `port:` adds a destination port.
    def to(value, port = nil) : Nil
      addresses(value).each { |address| @to << address }
      self.port(port) unless port.nil?
    end

    # Destination port(s) (`port 22`, `"1024:65535"`, `"> 1023"`, a range or
    # a list).
    def port(value) : Nil
      ports(value).each { |port| @to_ports << port }
    end

    # Source port(s).
    def from_port(value) : Nil
      ports(value).each { |port| @from_ports << port }
    end

    private def addresses(value) : Array(Address)
      list = value.is_a?(Array) ? value : [value]
      result = [] of Address
      list.each do |entry|
        if address = capture { Address.parse(entry.is_a?(Socket::IPAddress | Symbol | Address) ? entry : entry.to_s) }
          result << address
        end
      end
      result
    end

    private def ports(value) : Array(Port)
      list = value.is_a?(Array) ? value : [value]
      result = [] of Port
      proto = @protos.includes?(17_u8) && !@protos.includes?(6_u8) ? "udp" : "tcp"
      list.each do |entry|
        if port = capture { Port.parse(entry, proto) }
          result << port
        end
      end
      result
    end

    # --- filter options -----------------------------------------------------

    # `flags S/SA`, or `:any` for no flag check.
    def flags(value : String | Symbol) : Nil
      @flags_set = true
      if bits = capture { PF.parse_tcp_flags(value) }
        @rule.tcp_flags, @rule.tcp_flagset = bits
      end
    end

    # `keep state` (`true`), `no state` (`false`), or `:modulate`,
    # `:synproxy`.
    def state(value : Bool | Symbol | StateMode) : Nil
      @state_set = true
      @rule.state = case value
                    when StateMode         then value
                    when true, :keep       then StateMode::Keep
                    when false, :no, :none then StateMode::None
                    when :modulate         then StateMode::Modulate
                    when :synproxy         then StateMode::Synproxy
                    else
                      problem("unknown state #{value.inspect} (use true, false, :modulate or :synproxy)")
                      StateMode::Keep
                    end
    end

    def keep_state(value : Bool = true) : Nil
      state(value)
    end

    def no_state : Nil
      state(false)
    end

    def modulate_state : Nil
      state(:modulate)
    end

    def synproxy_state : Nil
      state(:synproxy)
    end

    def max_states(value : Int) : Nil
      @rule.max_states = value.to_u32
    end

    def max_src_states(value : Int) : Nil
      @rule.max_src_states = value.to_u32
    end

    def max_src_nodes(value : Int) : Nil
      @rule.max_src_nodes = value.to_u32
    end

    def max_src_conn(value : Int) : Nil
      @rule.max_src_conn = value.to_u32
    end

    # `max-src-conn-rate 10/5`: `"10/5"` or `{10, 5}`.
    def max_src_conn_rate(value : String | Tuple(Int32, Int32)) : Nil
      limit, seconds = case value
                       in String
                         parts = value.split('/')
                         {parts[0]?.try(&.to_i?) || 0, parts[1]?.try(&.to_i?) || 0}
                       in Tuple(Int32, Int32) then value
                       end
      problem("max_src_conn_rate needs \"limit/seconds\" with both > 0") if limit <= 0 || seconds <= 0
      @rule.max_src_conn_rate = {limit.to_u32, seconds.to_u32}
    end

    # `overload <table>`; `flush: true` or `flush: :global` also kills the
    # states of an offending source.
    def overload(table : String, flush : Bool | Symbol = false) : Nil
      name = table.lchop('<').rchop('>')
      capture { Address.valid_table_name!(name, table) }
      @rule.overload_table = name
      @rule.overload_flush = flush != false
      @rule.overload_flush_global = flush == :global
    end

    # `source-track` (`:global`, default) or `source-track rule` (`:rule`).
    def source_track(value : Symbol | Bool = :global) : Nil
      @rule.source_track = case value
                           when false   then SourceTrack::None
                           when :rule   then SourceTrack::Rule
                           when :global then SourceTrack::Global
                           else
                             problem("unknown source_track #{value.inspect} (use :global or :rule)")
                             SourceTrack::None
                           end
    end

    def sloppy(value : Bool = true) : Nil
      @rule.sloppy = value
    end

    def if_bound(value : Bool = true) : Nil
      @rule.if_bound = value
    end

    def no_sync(value : Bool = true) : Nil
      @rule.no_sync = value
    end

    # A per-rule state timeout, e.g. `timeout "tcp.established", 600`.
    def timeout(name : String | Symbol, seconds : Int) : Nil
      if index = Timeout.index?(name)
        @rule.timeouts[index] = seconds.to_u32
      else
        problem("unknown timeout #{name.inspect}")
      end
    end

    # Per-rule state timeouts as a hash (`timeouts: {"tcp.established" => 600}`).
    def timeouts(values : Hash | NamedTuple) : Nil
      values.each { |name, seconds| timeout(name.to_s, seconds) }
    end

    # `label "..."` (up to 5 labels).
    def label(value : String | Array(String)) : Nil
      (value.is_a?(Array) ? value : [value]).each do |text|
        problem("label too long: #{text.inspect}") if text.bytesize >= LibPF::PF_RULE_LABEL_SIZE
        problem("label contains a NUL byte: #{text.inspect}") if text.includes?('\0')
        @rule.labels << text
      end
      problem("at most #{LibPF::PF_RULE_MAX_LABELS} labels") if @rule.labels.size > LibPF::PF_RULE_MAX_LABELS
    end

    def tag(name : String) : Nil
      problem("tag too long: #{name.inspect}") if name.bytesize >= LibPF::PF_TAG_NAME_SIZE
      problem("tag contains a NUL byte: #{name.inspect}") if name.includes?('\0')
      @rule.tag = name
    end

    # `tagged name`, `! tagged name` (`"!name"`).
    def tagged(name : String) : Nil
      @rule.tagged_negated = name.starts_with?('!')
      name = name.lchop('!').strip
      problem("tag too long: #{name.inspect}") if name.bytesize >= LibPF::PF_TAG_NAME_SIZE
      problem("tag contains a NUL byte: #{name.inspect}") if name.includes?('\0')
      @rule.tagged = name
    end

    # `prio 0..7`.
    def prio(value : Int) : Nil
      problem("prio must be 0..7") unless 0 <= value <= 7
      @rule.prio = value.clamp(0, 7).to_u8
    end

    # `set prio 3` or `set prio (3, 6)` (`{3, 6}`).
    def set_prio(value : Int | Tuple(Int32, Int32)) : Nil # ameba:disable Naming/AccessorMethodName
      a, b = value.is_a?(Tuple) ? value : {value, value}
      problem("set_prio must be 0..7") unless 0 <= a <= 7 && 0 <= b <= 7
      @rule.set_prio = {a.clamp(0, 7).to_u8, b.clamp(0, 7).to_u8}
    end

    def rtable(value : Int) : Nil
      @rule.rtable = value.to_i32
    end

    # `probability 20%`: a percentage (`20`, `"20%"`, `0.5`).
    def probability(value : Number | String) : Nil
      percent = value.is_a?(String) ? (value.rchop('%').to_f? || -1.0) : value.to_f
      problem("probability must be 0..100 %") unless 0.0 <= percent <= 100.0
      @rule.probability = (percent.clamp(0.0, 100.0) / 100.0 * (UInt32::MAX.to_f + 1.0)).clamp(0.0, UInt32::MAX.to_f).to_u32
    end

    # `dnpipe 1`: shapes matching packets with dummynet pipe 1
    # (`FreeBSD::Dummynet.configure_pipe`); `{1, 2}` uses pipe 2 for the
    # replies (`dnpipe (1, 2)`).
    def dnpipe(value : Int | Tuple(Int32, Int32)) : Nil
      dummynet(value, queue: false)
    end

    # `dnqueue 1` / `dnqueue (1, 2)`: like `dnpipe`, with dummynet queues
    # (`FreeBSD::Dummynet.configure_queue`).
    def dnqueue(value : Int | Tuple(Int32, Int32)) : Nil
      dummynet(value, queue: true)
    end

    private def dummynet(value : Int | Tuple(Int32, Int32), *, queue : Bool) : Nil
      problem("give dnpipe or dnqueue once") if @rule.dummynet
      number, reply = value.is_a?(Tuple) ? value : {value, 0}
      problem("dummynet numbers must be 0..65535") unless 0 <= number <= 65535 && 0 <= reply <= 65535
      problem("dnpipe/dnqueue need a number") if number.zero? && reply.zero?
      number = number.clamp(0, 65535)
      reply = reply.clamp(0, 65535)
      @rule.dummynet = queue ? DummynetTarget.queue(number, reply) : DummynetTarget.pipe(number, reply)
    end

    def allow_opts(value : Bool = true) : Nil
      @rule.allow_opts = value
    end

    # `block drop` (`:drop`), `block return` (`:return`), `return-rst`
    # (`:return_rst`), `return-icmp` (`:return_icmp`).
    def policy(value : Symbol | BlockPolicy) : Nil
      @rule.block_policy = case value
                           when BlockPolicy  then value
                           when :drop        then BlockPolicy::Drop
                           when :return      then BlockPolicy::Return
                           when :return_rst  then BlockPolicy::ReturnRst
                           when :return_icmp then BlockPolicy::ReturnIcmp
                           else
                             problem("unknown policy #{value.inspect} (use :drop, :return, :return_rst or :return_icmp)")
                             BlockPolicy::Drop
                           end
    end

    # `route-to (em1 192.0.2.1)`: one or more `"(if addr)"` or `"if"`.
    def route_to(value) : Nil
      routes(RouteType::RouteTo, value)
    end

    def reply_to(value) : Nil
      routes(RouteType::ReplyTo, value)
    end

    def dup_to(value) : Nil
      routes(RouteType::DupTo, value)
    end

    private def routes(type : RouteType, value) : Nil
      @rule.route = type
      (value.is_a?(Array) ? value : [value]).each do |entry|
        if target = capture { PoolAddress.parse(entry, route: true) }
          @routes << target
        end
      end
    end

    # --- translation options ------------------------------------------------

    # `nat … -> target`, or `nat-to target` on a pass or match rule
    # (FreeBSD 15).
    def nat_to(value) : Nil
      @kind.translation? ? target(value) : target(value, @nat_target)
    end

    # `rdr … -> target`, or `rdr-to target` on a pass or match rule.
    def rdr_to(value) : Nil
      @kind.translation? ? target(value) : target(value, @rdr_target)
    end

    # `af-to inet from 192.0.2.1 [to 192.0.2.10]`: translates between IPv4
    # and IPv6 (NAT64 / NAT46) on a pass rule. `from` is the new source,
    # `to` the new destination (without it, the destination is taken from
    # the embedded address of a /96 prefix).
    def af_to(family : Symbol | Family, from source, to destination = nil) : Nil
      @af_to = if family.is_a?(Family)
                 family
               elsif family == :inet
                 Family::Inet
               elsif family == :inet6
                 Family::Inet6
               else
                 problem("af_to needs :inet or :inet6, not #{family.inspect}")
                 Family::Unspec
               end
      target(source, @nat_target)
      target(destination, @rdr_target) if destination
    end

    # `af_to: {:inet, "192.0.2.1"}` or `{:inet, "192.0.2.1", "192.0.2.10"}`
    # as a keyword.
    def af_to(value : Tuple) : Nil
      af_to(value[0], value[1], value[2]?)
    end

    # `binat … -> target`, or `binat-to target` on a pass or match rule: one
    # to one between the rule's `from` and *value*. Like pfctl it makes two
    # rules, an outgoing `nat-to` with static ports and an incoming `rdr-to`,
    # so the rule itself has no direction. *value* is one address, or a network as
    # large as `from`.
    def binat_to(value) : Nil
      @kind.translation? ? target(value) : target(value, @binat_target)
    end

    private def target(value, list = @target) : Nil
      (value.is_a?(Array) ? value : [value]).each do |entry|
        if address = capture { PoolAddress.parse(entry) }
          list << address
        end
      end
    end

    # nat: source port range (`1024:65535`, `5000`); rdr: target port
    # (`8080`, `8080:8090`).
    def nat_port(value) : Nil
      @target_port = @nat_port = capture { Port.parse(value) }
    end

    def rdr_port(value) : Nil
      @target_port = @rdr_port = capture { Port.parse(value) }
    end

    def static_port(value : Bool = true) : Nil
      @static_port = value
    end

    # `round-robin`, `random`, `source-hash`, `bitmask`.
    def pool(value : Symbol | PoolType) : Nil
      @rule.pool.type = case value
                        when PoolType     then value
                        when :round_robin then PoolType::RoundRobin
                        when :random      then PoolType::Random
                        when :source_hash then PoolType::SourceHash
                        when :bitmask     then PoolType::Bitmask
                        else
                          problem("unknown pool type #{value.inspect}")
                          PoolType::None
                        end
    end

    def round_robin : Nil
      pool(:round_robin)
    end

    def sticky_address(value : Bool = true) : Nil
      @rule.pool.sticky_address = value
    end

    # `nat pass` / `rdr pass`.
    def pass(value : Bool = true) : Nil
      @rule.pass_through = value
    end

    # --- building -----------------------------------------------------------

    # :nodoc:
    def anchor_call=(name : String) : Nil
      @rule.anchor_call = name
    end

    # :nodoc:
    # The kernel rules (after pfctl's expansion), or the problems found.
    def build(problems : Array(String)) : Array(Rule)
      validate
      unless @problems.empty?
        problems.concat(@problems)
        return [] of Rule
      end
      interfaces = @interfaces.empty? ? [{"", false}] : @interfaces
      protos = @protos.empty? ? [0_u8] : @protos
      froms = @from.empty? ? [Address.any] : @from
      tos = @to.empty? ? [Address.any] : @to
      from_ports = @from_ports.empty? ? [Port::NONE] : @from_ports
      to_ports = @to_ports.empty? ? [Port::NONE] : @to_ports
      rules = [] of Rule
      interfaces.each do |(ifname, negated)|
        protos.each do |proto|
          froms.each do |src|
            tos.each do |dst|
              from_ports.each do |sport|
                to_ports.each do |dport|
                  if @binat_target.empty?
                    expand(ifname, negated, proto, src, dst, sport, dport).try { |rule| rules << rule }
                  else
                    rules.concat(binat_pair(ifname, negated, proto, src, dst, sport, dport))
                  end
                end
              end
            end
          end
        end
      end
      problems << "#{@label}: no combination of addresses matches the address family" if rules.empty?
      rules
    end

    # The two rules of `binat-to` (pfctl: apply_redirspec, expand_rule).
    private def binat_pair(ifname : String, negated : Bool, proto : UInt8, src : Address, dst : Address,
                           sport : Port, dport : Port) : Array(Rule)
      external = @binat_target.first
      outgoing = expand(ifname, negated, proto, src, dst, sport, dport)
      incoming = expand(ifname, negated, proto, dst, external.address, dport, sport)
      return [] of Rule unless outgoing && incoming
      # A network is mapped address by address: the host part stays.
      type = src.prefix == HOST_BITS[src.family]? ? PoolType::None : PoolType::Bitmask
      outgoing.direction = Direction::Out
      outgoing.nat_pool = Pool.new
      outgoing.nat_pool.addresses = [external]
      outgoing.nat_pool.type = type # ports 0:0 are `static-port`
      incoming.direction = Direction::In
      incoming.rdr_pool = Pool.new
      incoming.rdr_pool.addresses = [PoolAddress.new(src)]
      incoming.rdr_pool.type = type
      [outgoing, incoming]
    end

    HOST_BITS = {Family::Inet => 32, Family::Inet6 => 128}

    private def validate_binat_to : Nil
      return if @binat_target.empty?
      problem("a block rule does not translate (binat_to)") if @kind.block?
      problem("binat_to makes an incoming and an outgoing rule: give no direction") if @direction_set
      validate_binat_options
      validate_binat_addresses
    end

    private def validate_binat_options : Nil
      unless @nat_target.empty? && @rdr_target.empty? && @af_to.unspec?
        problem("binat_to cannot be used with nat_to, rdr_to or af_to")
      end
      if @static_port || @nat_port || @rdr_port || !@rule.pool.type.none? || @rule.pool.sticky_address?
        problem("binat_to takes no ports and no pool options")
      end
      problem("binat_to cannot be used with route_to, reply_to or dup_to") unless @routes.empty?
    end

    private def validate_binat_addresses : Nil
      if @binat_target.size > 1 || @from.size != 1
        problem("binat_to maps one from address to one target")
        return
      end
      external = @binat_target.first.address
      if {@from.first, external}.any? { |address| !address.kind.network? || address.negated? || address.any_address? }
        problem("binat_to needs an address or a network on both sides")
      elsif @from.first.family != external.family || @from.first.prefix != external.prefix
        problem("binat_to needs two addresses of the same family, or two networks of the same size")
      end
    end

    private def validate : Nil # ameba:disable Metrics/CyclomaticComplexity
      kind = @kind
      unless @to_ports.empty? && @from_ports.empty?
        if @protos.empty? || @protos.any? { |number| number != 6 && number != 17 && number != 132 }
          problem("a port needs proto tcp, udp or sctp")
        end
      end
      if @flags_set && !(@rule.tcp_flags == 0 && @rule.tcp_flagset == 0) && @protos.any? { |number| number != 6 }
        problem("flags only apply to tcp")
      end
      if kind.translation?
        problem("a translation rule has no direction") if @direction_set
        problem("a translation rule has no quick") if @rule.quick?
        problem("a translation rule keeps no state and has no flags") if @state_set || @flags_set
        problem("route-to, reply-to and dup-to are for filter rules") unless @routes.empty?
        problem("dnpipe and dnqueue are for filter rules") if @rule.dummynet
        negative = kind.no_nat? || kind.no_rdr? || kind.no_binat?
        if negative
          problem("a \"no\" rule has no target") unless @target.empty?
        elsif @target.empty? && @rule.anchor_call.nil?
          problem("needs a target (#{kind.nat? ? "nat_to" : kind.rdr? ? "rdr_to" : "binat_to"})")
        end
        problem("static_port is for nat rules") if @static_port && !kind.nat?
        if kind.binat?
          problem("binat needs exactly one target address") if @target.size > 1
          problem("binat takes no ports") unless @to_ports.empty? && @from_ports.empty? && @target_port.nil?
        end
      else
        validate_binat_to
        problem("pass is for nat and rdr rules") if @rule.pass_through?
        translates = !@nat_target.empty? || !@rdr_target.empty?
        problem("a block rule does not translate (nat_to, rdr_to, af_to)") if translates && kind.block?
        problem("static_port needs nat_to") if @static_port && (@nat_target.empty? || !@af_to.unspec?)
        unless @af_to.unspec?
          problem("af_to is not supported on match rules") if kind.match?
          problem("af_to needs the rule's family (inet or inet6)") if @rule.family.unspec?
          problem("af_to must name the other address family") if @rule.family == @af_to
          problem("af_to cannot be used with route_to, reply_to or dup_to") unless @routes.empty?
          if (@nat_target + @rdr_target).any? { |entry| !entry.address.family.unspec? && entry.address.family != @af_to }
            problem("af_to addresses must be in the target address family")
          end
        end
        unless @routes.empty?
          problem("routing needs a direction (in or out)") unless @direction_set
          problem("a block rule does not route") if kind.block?
          # The ioctl interface cannot set the options of the route pool, so
          # several targets could not be spread the way pfctl spreads them.
          problem("route_to, reply_to and dup_to take one target") if @routes.size > 1
          problem("pool options are for nat, rdr and binat targets") if !@rule.pool.type.none? || @rule.pool.sticky_address?
        end
      end
      if @rule.sloppy? && (@rule.state.modulate? || @rule.state.synproxy?)
        problem("sloppy state matching cannot be used with synproxy state or modulate state")
      end
      if @rule.anchor_call && (@state_set || !@target.empty?)
        problem("an anchor rule has no state and no target")
      end
      if @rule.source_track.global? && (@rule.max_src_nodes != 0 || @rule.max_src_conn != 0 || @rule.max_src_conn_rate[0] != 0)
        problem("max_src_nodes, max_src_conn and max_src_conn_rate are incompatible with source_track :global")
      end
    end

    private def expand(ifname : String, ifnot : Bool, proto : UInt8, src : Address, dst : Address, # ameba:disable Metrics/CyclomaticComplexity
                       sport : Port, dport : Port) : Rule?
      base = @rule
      family = base.family
      targets = @target
      [src, dst].each do |address|
        next if address.family.unspec?
        return if !family.unspec? && family != address.family
        family = address.family if family.unspec?
      end
      if base.action.translation? && family.unspec?
        targets.each { |target| family = target.address.family if family.unspec? && !target.address.family.unspec? }
      end
      routes = @routes.select { |target| target.address.family.unspec? || family.unspec? || target.address.family == family }
      return if !@routes.empty? && routes.empty?
      # pfctl: a rule without a family takes the one of its route target
      routes.each { |target| family = target.address.family if family.unspec? && !target.address.family.unspec? }
      if !targets.empty? && targets.all? { |target| !target.address.family.unspec? && !family.unspec? && target.address.family != family }
        return
      end
      targets = targets.select { |target| target.address.family.unspec? || family.unspec? || target.address.family == family }

      rule = Rule.new(base.action)
      copy_options(base, rule)
      rule.family = family
      rule.interface = ifname.empty? ? nil : ifname
      rule.interface_negated = ifnot
      rule.proto = proto
      rule.from = src
      rule.to = dst
      rule.from_port = sport
      rule.to_port = dport
      apply_defaults(rule)
      apply_pool(rule, targets, routes, dport)
      return unless apply_filter_pools(rule, family)
      rule
    end

    # nat-to, rdr-to and af-to of a filter rule (pfctl: apply_nat_ports,
    # apply_rdr_ports, apply_redirspec). False when no target fits the
    # rule's family.
    private def apply_filter_pools(rule : Rule, family : Family) : Bool # ameba:disable Metrics/CyclomaticComplexity
      return true if rule.action.translation?
      rule.pool = Pool.new if rule.route.none?
      rule.af_to = @af_to
      pool_family = @af_to.unspec? ? family : @af_to
      fits = ->(list : Array(PoolAddress)) do
        list.select { |entry| entry.address.family.unspec? || pool_family.unspec? || entry.address.family == pool_family }
      end
      nat = fits.call(@nat_target)
      rdr = fits.call(@rdr_target)
      return false if (!@nat_target.empty? && nat.empty?) || (!@rdr_target.empty? && rdr.empty?)
      unless nat.empty?
        fill_pool(rule.nat_pool, nat)
        low, high = 0_u16, 0_u16
        if port = @nat_port
          low = port.low
          high = port.op.range? ? port.high : 0_u16
        end
        if low == 0 && high == 0
          low, high = K::PF_NAT_PROXY_PORT_LOW.to_u16, K::PF_NAT_PROXY_PORT_HIGH.to_u16
        elsif high == 0
          high = low
        end
        low, high = 0_u16, 0_u16 if @static_port
        rule.nat_pool.proxy_port = {low, high}
      end
      unless rdr.empty?
        fill_pool(rule.rdr_pool, rdr)
        if port = @rdr_port
          rule.rdr_pool.proxy_port = {port.low, port.op.range? ? port.high : 0_u16}
        end
      end
      true
    end

    private def fill_pool(pool : Pool, entries : Array(PoolAddress)) : Nil
      pool.addresses = entries
      pool.type = @rule.pool.type
      pool.sticky_address = @rule.pool.sticky_address?
      if pool.type.none? && (entries.size > 1 || entries.any?(&.address.kind.table?) ||
         entries.any? { |e| e.address.kind.interface? && !e.address.interface_flags.no_alias? })
        pool.type = PoolType::RoundRobin
      end
      Random::Secure.random_bytes(pool.key) if pool.type.source_hash? && pool.key.all?(&.zero?)
    end

    private def copy_options(from : Rule, to : Rule) : Nil
      to.direction = from.direction
      to.quick = from.quick?
      to.log = from.log?
      to.log_all = from.log_all?
      to.log_interface = from.log_interface
      to.tcp_flags = from.tcp_flags
      to.tcp_flagset = from.tcp_flagset
      to.state = from.state
      to.block_policy = from.block_policy
      to.max_states = from.max_states
      to.max_src_nodes = from.max_src_nodes
      to.max_src_states = from.max_src_states
      to.max_src_conn = from.max_src_conn
      to.max_src_conn_rate = from.max_src_conn_rate
      to.overload_table = from.overload_table
      to.overload_flush = from.overload_flush?
      to.overload_flush_global = from.overload_flush_global?
      to.source_track = from.source_track
      to.sloppy = from.sloppy?
      to.if_bound = from.if_bound?
      to.no_sync = from.no_sync?
      to.timeouts = from.timeouts.dup
      to.labels = from.labels.dup
      to.tag = from.tag
      to.tagged = from.tagged
      to.tagged_negated = from.tagged_negated?
      to.prio = from.prio
      to.set_prio = from.set_prio
      to.rtable = from.rtable
      to.probability = from.probability
      to.dummynet = from.dummynet
      to.allow_opts = from.allow_opts?
      to.pass_through = from.pass_through?
      to.route = from.route
      to.anchor_call = from.anchor_call
      to.pool.type = from.pool.type
      to.pool.sticky_address = from.pool.sticky_address?
    end

    # pfctl's defaults (sbin/pfctl/parse.y: pfrule, natrule, expand_rule).
    private def apply_defaults(rule : Rule) : Nil # ameba:disable Metrics/CyclomaticComplexity
      kind = rule.action
      return if kind.translation?
      # 'keep state' by default on pass rules
      rule.state = StateMode::Keep if kind.pass? && !@state_set && rule.anchor_call.nil?
      # 'flags S/SA' by default on stateful rules
      if !kind.block? && !@flags_set && !rule.state.none? && !kind.match? && rule.anchor_call.nil?
        rule.tcp_flags = 0x02_u8
        rule.tcp_flagset = 0x12_u8
      end
      if rule.proto != 0 && rule.proto != 6
        rule.tcp_flags = 0_u8
        rule.tcp_flagset = 0_u8
        rule.state = StateMode::Keep if rule.state.modulate? || rule.state.synproxy?
      end
      if kind.block? && (rule.block_policy.return? || rule.block_policy.return_icmp?)
        rule.return_icmp = K::RETURN_ICMP_DEFAULT.to_u16
        rule.return_icmp6 = K::RETURN_ICMP6_DEFAULT.to_u16
      end
      # source tracking implied by the per-source limits
      if rule.max_src_nodes != 0 || rule.max_src_conn != 0 || rule.max_src_conn_rate[0] != 0
        rule.source_track = SourceTrack::Rule
      elsif rule.max_src_states != 0 && rule.source_track.none?
        rule.source_track = SourceTrack::Global
      end
      adaptive = rule.timeouts[Timeout::ADAPTIVE_START] != 0 || rule.timeouts[Timeout::ADAPTIVE_END] != 0
      if !adaptive && rule.max_states != 0
        rule.timeouts[Timeout::ADAPTIVE_START] = (rule.max_states // 10) * 6
        rule.timeouts[Timeout::ADAPTIVE_END] = (rule.max_states // 10) * 12
      end
      if !rule.source_track.none? && rule.timeouts[Timeout::SRC_NODE] < rule.max_src_conn_rate[1]
        rule.timeouts[Timeout::SRC_NODE] = rule.max_src_conn_rate[1]
      end
    end

    private def apply_pool(rule : Rule, targets : Array(PoolAddress), routes : Array(PoolAddress), dport : Port) : Nil # ameba:disable Metrics/CyclomaticComplexity
      pool = rule.pool
      entries = rule.action.translation? ? targets : routes
      return if entries.empty?
      pool.addresses = entries
      if pool.type.none? && (entries.size > 1 || entries.any?(&.address.kind.table?) ||
         entries.any? { |e| e.address.kind.interface? && !e.address.interface_flags.no_alias? })
        pool.type = PoolType::RoundRobin
      end
      if pool.type.source_hash? && pool.key.all?(&.zero?)
        Random::Secure.random_bytes(pool.key)
      end
      case rule.action
      when .nat?
        low, high = 0_u16, 0_u16
        if port = @target_port
          low = port.low
          high = port.op.range? ? port.high : 0_u16
        end
        if low == 0 && high == 0
          low, high = K::PF_NAT_PROXY_PORT_LOW.to_u16, K::PF_NAT_PROXY_PORT_HIGH.to_u16
        elsif high == 0
          high = low
        end
        low, high = 0_u16, 0_u16 if @static_port
        pool.proxy_port = {low, high}
      when .rdr?
        if port = @target_port
          pool.proxy_port = {port.low, port.op.range? ? port.high : 0_u16}
        end
      end
    end
  end

  # A table defined with a rule set (`table <name> persist { … }`).
  record TableSpec, name : String, addresses : Array(TableAddress), flags : UInt32

  # A complete rule set for one anchor: rules, tables and inline anchors,
  # loaded atomically by `PF.load`. Within a block passed to `PF.load` or
  # `PF.ruleset`, the methods below are the pf.conf statements.
  class Definition
    getter rules = [] of Rule
    getter tables = [] of TableSpec
    getter anchors = {} of String => Definition
    getter problems = [] of String

    # `pass in|out …`
    def pass(direction : Symbol? = nil, **options) : Nil
      add(Action::Pass, "pass", direction, **options) { }
    end

    def pass(direction : Symbol? = nil, **options, &) : Nil
      spec = new_spec(Action::Pass, "pass", direction, **options)
      with spec yield spec
      finish(spec)
    end

    # `block in|out …` (see `RuleSpec#policy` for `block return`).
    def block(direction : Symbol? = nil, **options) : Nil
      add(Action::Block, "block", direction, **options) { }
    end

    def block(direction : Symbol? = nil, **options, &) : Nil
      spec = new_spec(Action::Block, "block", direction, **options)
      with spec yield spec
      finish(spec)
    end

    # `match in|out …`
    def match(direction : Symbol? = nil, **options) : Nil
      add(Action::Match, "match", direction, **options) { }
    end

    def match(direction : Symbol? = nil, **options, &) : Nil
      spec = new_spec(Action::Match, "match", direction, **options)
      with spec yield spec
      finish(spec)
    end

    # `nat on em0 from … -> nat_to`
    def nat(**options) : Nil
      add(Action::Nat, "nat", nil, **options) { }
    end

    def no_nat(**options) : Nil
      add(Action::NoNat, "no nat", nil, **options) { }
    end

    # `rdr on em0 proto tcp to … port 80 -> rdr_to port rdr_port`
    def rdr(**options) : Nil
      add(Action::Rdr, "rdr", nil, **options) { }
    end

    def no_rdr(**options) : Nil
      add(Action::NoRdr, "no rdr", nil, **options) { }
    end

    # `binat on em0 from internal -> binat_to`
    def binat(**options) : Nil
      add(Action::Binat, "binat", nil, **options) { }
    end

    def no_binat(**options) : Nil
      add(Action::NoBinat, "no binat", nil, **options) { }
    end

    # `anchor "name" …`: evaluates the named anchor's rules (load them with
    # `PF.load(anchor: "this/name")`, or inline with a block). `"name/*"`
    # evaluates the anchors below it.
    def anchor(name : String, direction : Symbol? = nil, **options) : Nil
      anchor_rule(Action::Pass, name, direction, **options)
    end

    def anchor(name : String, direction : Symbol? = nil, **options, &) : Nil
      anchor_rule(Action::Pass, name, direction, **options)
      inline(name) { |definition| with definition yield definition }
    end

    # `nat-anchor "name"`, `rdr-anchor "name"`, `binat-anchor "name"`.
    def nat_anchor(name : String, **options) : Nil
      anchor_rule(Action::Nat, name, nil, **options)
    end

    def rdr_anchor(name : String, **options) : Nil
      anchor_rule(Action::Rdr, name, nil, **options)
    end

    def binat_anchor(name : String, **options) : Nil
      anchor_rule(Action::Binat, name, nil, **options)
    end

    # `table <name> [persist] [const] [counters] { addresses }`.
    def table(name : String, addresses = [] of String, *, persist : Bool = false, const : Bool = false,
              counters : Bool = false) : Nil
      name = name.lchop('<').rchop('>')
      begin
        Address.valid_table_name!(name)
        list = (addresses.is_a?(Array) ? addresses : [addresses]).map { |entry| TableAddress.parse(entry) }
        flags = 0_u32
        flags |= K::PFR_TFLAG_PERSIST if persist
        flags |= K::PFR_TFLAG_CONST if const
        flags |= K::PFR_TFLAG_COUNTERS if counters
        @problems << "table <#{name}> defined twice" if @tables.any? { |defined| defined.name == name }
        @tables << TableSpec.new(name, list, flags)
      rescue ex : ArgumentError
        @problems << "table <#{name}>: #{ex.message}"
      end
    end

    # Adds an already built rule.
    def rule(rule : Rule) : Nil
      @rules << rule
    end

    private def anchor_rule(rule_kind : Action, anchor_name : String, rule_direction, **options) : Nil
      action, name, direction = rule_kind, anchor_name, rule_direction
      if reason = PF.anchor_problem(name, wildcard: true)
        @problems << "anchor: bad name #{name.inspect} (#{reason})"
        return
      end
      label = action.pass? ? "anchor \"#{name}\"" : "#{RuleFormatter::ANCHORS[action]} \"#{name}\""
      add(action, label, direction, **options) { |spec| spec.anchor_call = name }
    end

    private def inline(name : String, &) : Nil
      if name.includes?('/')
        @problems << "anchor \"#{name}\": inline anchors cannot have '/' in their name"
        return
      end
      if reason = PF.anchor_problem(name)
        @problems << "anchor #{name.inspect}: bad name (#{reason})"
        return
      end
      definition = @anchors[name]? || Definition.new
      yield definition
      @anchors[name] = definition
    end

    private def add(rule_kind : Action, rule_title : String, rule_direction, **options, & : RuleSpec ->) : Nil
      spec = new_spec(rule_kind, rule_title, rule_direction, **options)
      yield spec
      finish(spec)
    end

    private def new_spec(rule_kind : Action, rule_title : String, rule_direction, **options) : RuleSpec
      spec = RuleSpec.new(rule_kind, rule_title)
      spec.direction(rule_direction) unless rule_direction.nil?
      spec.apply(**options)
      spec
    end

    private def finish(spec : RuleSpec) : Nil
      @rules.concat(spec.build(@problems))
    end

    # Every problem of this definition and its inline anchors.
    def all_problems(prefix : String = "") : Array(String)
      list = @problems.map { |text| prefix.empty? ? text : "#{prefix}: #{text}" }
      @anchors.each do |name, definition|
        list.concat(definition.all_problems(prefix.empty? ? "anchor \"#{name}\"" : "#{prefix}/#{name}"))
      end
      list
    end

    # Raises `RuleError` listing every problem, if there are any.
    def validate! : self
      problems = all_problems
      raise RuleError.new(problems) unless problems.empty?
      self
    end

    # The rule set as pfctl would print it (`pfctl -sr` / `-sn` order:
    # tables first, then rules by rule set).
    def to_s(io : IO) : Nil
      @tables.each do |table|
        io << "table <" << table.name << '>'
        io << " const" if table.flags & K::PFR_TFLAG_CONST != 0
        io << " persist" if table.flags & K::PFR_TFLAG_PERSIST != 0
        io << " counters" if table.flags & K::PFR_TFLAG_COUNTERS != 0
        io << " {"
        table.addresses.each { |address| io << ' ' << address }
        io << " }\n"
      end
      @rules.each { |rule| io << rule << '\n' }
      @ether_rules.each { |rule| io << rule << '\n' }
    end
  end

  # Kernel indices of state timeouts (`pf_timeouts` in pfctl).
  module Timeout
    NAMES = {
      "tcp.first" => 0, "tcp.opening" => 1, "tcp.established" => 2, "tcp.closing" => 3,
      "tcp.finwait" => 4, "tcp.closed" => 5, "udp.first" => 6, "udp.single" => 7,
      "udp.multiple" => 8, "icmp.first" => 9, "icmp.error" => 10, "other.first" => 11,
      "other.single" => 12, "other.multiple" => 13, "frag" => 14, "interval" => 15,
      "adaptive.start" => 16, "adaptive.end" => 17, "src.track" => 18, "tcp.tsdiff" => 19,
      "sctp.first" => 20, "sctp.opening" => 21, "sctp.established" => 22,
      "sctp.closing" => 23, "sctp.closed" => 24,
    }
    ADAPTIVE_START = 16
    ADAPTIVE_END   = 17
    SRC_NODE       = 18

    # The index of a timeout name (`"tcp.established"`, `:tcp_established`).
    def self.index?(name : String | Symbol) : Int32?
      text = name.to_s
      NAMES[text]? || NAMES[text.sub('_', '.')]?
    end

    def self.index(name : String | Symbol) : Int32
      index?(name) || raise ArgumentError.new("unknown timeout #{name.inspect} (one of #{NAMES.keys.join(", ")})")
    end
  end
end
