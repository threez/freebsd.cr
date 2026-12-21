module FreeBSD::PF
  # Protocol names pfctl prints (from /etc/protocols, like pfctl).
  def self.protocol_name(proto : Int) : String?
    return if proto == 0
    {% if flag?(:freebsd) %}
      PF.netdb_lock.synchronize do
        entry = LibPF.getprotobynumber(proto)
        return String.new(entry.value.p_name) unless entry.null?
      end
    {% end %}
    nil
  end

  # The protocol number of a name (`"tcp"`, `:udp`) or number.
  def self.protocol_number(value : Int) : UInt8
    raise ArgumentError.new("protocol #{value} out of range") unless 0 <= value <= 255
    value.to_u8
  end

  def self.protocol_number(value : String | Symbol) : UInt8
    name = value.to_s
    if number = name.to_i?
      return protocol_number(number)
    end
    {% if flag?(:freebsd) %}
      PF.netdb_lock.synchronize do
        entry = LibPF.getprotobyname(name)
        return entry.value.p_proto.to_u8 unless entry.null?
      end
    {% end %}
    raise ArgumentError.new("unknown protocol #{name.inspect}")
  end

  # :nodoc:
  TCP_FLAG_CHARS = "FSRPAUEW"

  # Parses TCP flags as pf.conf writes them (`"S/SA"`, `"/SA"`) into
  # {flags, flagset}. `:any` (or `"any"`) is {0, 0}: no flag check.
  def self.parse_tcp_flags(value : String | Symbol) : {UInt8, UInt8}
    return {0_u8, 0_u8} if value == :any || value == "any"
    text = value.to_s
    set, slash, mask = text.partition('/')
    raise ArgumentError.new("TCP flags must look like \"S/SA\": #{text.inspect}") if slash.empty? || mask.empty?
    {flag_bits(set, text), flag_bits(mask, text)}
  end

  private def self.flag_bits(text : String, original : String) : UInt8
    bits = 0_u8
    text.each_char do |char|
      index = TCP_FLAG_CHARS.index(char) || raise ArgumentError.new("bad TCP flag #{char.inspect} in #{original.inspect}")
      bits |= (1_u8 << index)
    end
    bits
  end

  # :nodoc:
  def self.format_tcp_flags(bits : UInt8) : String
    String.build do |io|
      TCP_FLAG_CHARS.each_char_with_index do |char, index|
        io << char if bits.bit(index) == 1
      end
    end
  end

  # :nodoc:
  # Prints a rule like pfctl's print_rule() (sbin/pfctl/pfctl_parser.c),
  # for the rule features this library builds.
  struct RuleFormatter
    ACTIONS = {
      Action::Pass => "pass", Action::Block => "block", Action::Scrub => "scrub",
      Action::NoScrub => "no scrub", Action::Nat => "nat", Action::NoNat => "no nat",
      Action::Binat => "binat", Action::NoBinat => "no binat", Action::Rdr => "rdr",
      Action::NoRdr => "no rdr", Action::Match => "match",
    }
    ANCHORS = {
      Action::Pass => "anchor", Action::Block => "anchor", Action::Scrub => "anchor",
      Action::NoScrub => "anchor", Action::Nat => "nat-anchor", Action::NoNat => "nat-anchor",
      Action::Binat => "binat-anchor", Action::NoBinat => "binat-anchor",
      Action::Rdr => "rdr-anchor", Action::NoRdr => "rdr-anchor",
    }
    # pf_timeouts[] of pfctl, by kernel index.
    TIMEOUT_NAMES = {
      0 => "tcp.first", 1 => "tcp.opening", 2 => "tcp.established", 3 => "tcp.closing",
      4 => "tcp.finwait", 5 => "tcp.closed", 6 => "udp.first", 7 => "udp.single",
      8 => "udp.multiple", 9 => "icmp.first", 10 => "icmp.error", 11 => "other.first",
      12 => "other.single", 13 => "other.multiple", 14 => "frag", 15 => "interval",
      16 => "adaptive.start", 17 => "adaptive.end", 18 => "src.track",
      20 => "sctp.first", 21 => "sctp.opening", 22 => "sctp.established",
      23 => "sctp.closing", 24 => "sctp.closed",
    }

    def initialize(@rule : Rule, @numeric : Bool)
    end

    def print(io : IO) : Nil # ameba:disable Metrics/CyclomaticComplexity
      r = @rule
      anchor_call = r.anchor_call
      if r.action.match?
        io << "match"
      elsif anchor_call
        last = anchor_call.split('/').last
        io << (ANCHORS[r.action]? || "anchor")
        io << " \"" << anchor_call << '"' unless last.starts_with?('_')
      else
        io << (ACTIONS[r.action]? || "action(#{r.action.value})")
        io << " pass" if r.pass_through?
      end
      if r.action.block?
        case r.block_policy
        in .return?      then io << " return"
        in .return_rst?  then io << (r.return_ttl.zero? ? " return-rst" : " return-rst(ttl #{r.return_ttl})")
        in .return_icmp? then print_return_icmp(io)
        in .drop?        then io << " drop"
        end
      end
      io << " in" if r.direction.in?
      io << " out" if r.direction.out?
      if r.log?
        io << " log"
        if r.log_all? || r.log_interface != 0
          parts = [] of String
          parts << "all" if r.log_all?
          parts << "to pflog#{r.log_interface}" if r.log_interface != 0
          io << " (" << parts.join(", ") << ')'
        end
      end
      io << " quick" if r.quick?
      if name = r.interface
        io << (r.interface_negated? ? " on ! " : " on ") << name
      end
      unless r.route.none?
        io << case r.route
        when .route_to? then " route-to"
        when .reply_to? then " reply-to"
        else                 " dup-to"
        end
        io << ' '
        print_pool(io, Action::Pass)
      end
      io << ' ' << r.family.keyword if r.family.keyword
      if r.proto != 0
        io << " proto " << (PF.protocol_name(r.proto) || r.proto.to_s)
      end
      print_fromto(io)
      if r.tcp_flags != 0 || r.tcp_flagset != 0
        io << " flags " << PF.format_tcp_flags(r.tcp_flags) << '/' << PF.format_tcp_flags(r.tcp_flagset)
      elsif (r.action.pass? || r.action.match?) && (r.proto == 0 || r.proto == 6) &&
            anchor_call.nil? && !r.state.none?
        io << " flags any"
      end
      if prio = r.prio
        io << " prio " << prio
      end
      if set_prio = r.set_prio
        io << " set ("
        if set_prio[0] == set_prio[1]
          io << " prio " << set_prio[0]
        else
          io << " prio(" << set_prio[0] << ", " << set_prio[1] << ')'
        end
        io << " )"
      end
      if r.state.none? && r.action.pass? && anchor_call.nil?
        io << " no state"
      elsif r.state.keep?
        io << " keep state"
      elsif r.state.modulate?
        io << " modulate state"
      elsif r.state.synproxy?
        io << " synproxy state"
      end
      if r.probability != 0
        text = "%f" % (r.probability * 100.0 / (UInt32::MAX.to_f + 1.0))
        text = text.rstrip('0').rstrip('.')
        io << " probability " << text << '%'
      end
      print_state_options(io)
      io << " allow-opts" if r.allow_opts?
      r.labels.each { |label| io << " label \"" << label << '"' }
      r.dummynet.try { |target| io << ' ' << target }
      if tag = r.tag
        io << " tag " << tag
      end
      if tagged = r.tagged
        io << " !" if r.tagged_negated?
        io << " tagged " << tagged
      end
      io << " rtable " << r.rtable if r.rtable != -1
      return if anchor_call
      if r.action.nat? || r.action.binat? || r.action.rdr?
        io << " -> "
        print_pool(io, r.action)
      else
        afto = !r.af_to.unspec?
        unless r.nat_pool.empty?
          io << (afto ? " af-to #{r.af_to.inet? ? "inet" : "inet6"} from " : " nat-to ")
          print_pool(io, Action::Nat, r.nat_pool, afto ? r.af_to : r.family)
        end
        unless r.rdr_pool.empty?
          io << (afto ? " to " : " rdr-to ")
          print_pool(io, Action::Rdr, r.rdr_pool, afto ? r.af_to : r.family)
        end
      end
    end

    private def print_return_icmp(io : IO) : Nil
      r = @rule
      code4 = r.return_icmp & 0xff
      code6 = r.return_icmp6 & 0xff
      case r.family
      when .inet?  then io << " return-icmp(" << icmp_code_name(code4, false) << ')'
      when .inet6? then io << " return-icmp6(" << icmp_code_name(code6, true) << ')'
      else              io << " return-icmp(" << icmp_code_name(code4, false) << ", " << icmp_code_name(code6, true) << ')'
      end
    end

    # Unreachable codes, the only kind `return-icmp` sends.
    ICMP_UNREACH  = %w[net-unr host-unr proto-unr port-unr needfrag srcfail net-unk host-unk isolate net-prohib host-prohib net-tos host-tos filter-prohib host-preced cutoff-preced]
    ICMP6_UNREACH = %w[noroute-unr admin-unr beyond-unr addr-unr port-unr]

    private def icmp_code_name(code : Int, v6 : Bool) : String
      (v6 ? ICMP6_UNREACH : ICMP_UNREACH)[code]? || code.to_s
    end

    private def print_fromto(io : IO) : Nil
      r = @rule
      if r.from.any_address? && r.to.any_address? && !r.from.negated? && !r.to.negated? &&
         r.from_port.none? && r.to_port.none?
        io << " all"
        return
      end
      proto = r.proto == 6 ? "tcp" : "udp"
      io << " from "
      r.from.format(io, r.family)
      unless r.from_port.none?
        io << ' '
        r.from_port.format(io, proto, @numeric)
      end
      io << " to "
      r.to.format(io, r.family)
      unless r.to_port.none?
        io << ' '
        r.to_port.format(io, proto, @numeric)
      end
    end

    # Mirrors pfctl's `ropts` bookkeeping, including its quirk that an
    # `overload` option does not reset it (so the option after it gets no
    # comma when `overload` comes first).
    private def print_state_options(io : IO) : Nil # ameba:disable Metrics/CyclomaticComplexity
      r = @rule
      timeouts = r.timeouts.each_with_index.select { |(seconds, _)| !seconds.zero? }.to_a
      any = r.max_states != 0 || r.max_src_nodes != 0 || r.max_src_states != 0 ||
            r.no_sync? || !r.source_track.none? || r.if_bound? || r.sloppy? || !timeouts.empty?
      return unless any
      first = true
      emit = ->(text : String, reset : Bool) do
        io << ", " unless first
        io << text
        first = false if reset
      end
      io << " ("
      emit.call("max #{r.max_states}", true) if r.max_states != 0
      emit.call("no-sync", true) if r.no_sync?
      unless r.source_track.none?
        emit.call(r.source_track.rule? ? "source-track rule" : "source-track global", true)
      end
      emit.call("max-src-states #{r.max_src_states}", true) if r.max_src_states != 0
      emit.call("max-src-conn #{r.max_src_conn}", true) if r.max_src_conn != 0
      if r.max_src_conn_rate[0] != 0
        emit.call("max-src-conn-rate #{r.max_src_conn_rate[0]}/#{r.max_src_conn_rate[1]}", true)
      end
      emit.call("max-src-nodes #{r.max_src_nodes}", true) if r.max_src_nodes != 0
      if table = r.overload_table
        text = "overload <#{table}>"
        text += " flush" if r.overload_flush? || r.overload_flush_global?
        text += " global" if r.overload_flush_global?
        emit.call(text, false)
      end
      emit.call("if-bound", true) if r.if_bound?
      emit.call("sloppy", true) if r.sloppy?
      timeouts.each do |(seconds, index)|
        emit.call("#{TIMEOUT_NAMES[index]? || "inv.timeout"} #{seconds}", true)
      end
      io << ')'
    end

    private def print_pool(io : IO, kind : Action, pool : Pool = @rule.pool, family : Family = @rule.family) : Nil # ameba:disable Metrics/CyclomaticComplexity
      route = kind.pass?
      multiple = pool.addresses.size > 1
      io << "{ " if multiple
      pool.addresses.each_with_index do |entry, index|
        entry.format(io, family, route)
        if index < pool.addresses.size - 1
          io << ", "
        elsif multiple
          io << " }"
        end
      end
      low, high = pool.proxy_port
      case kind
      when .nat?
        if (low != K::PF_NAT_PROXY_PORT_LOW || high != K::PF_NAT_PROXY_PORT_HIGH) && (low != 0 || high != 0)
          io << (low == high ? " port #{low}" : " port #{low}:#{high}")
        end
      when .rdr?
        if low != 0
          io << " port " << low
          io << ':' << high if high != 0 && high != low
        end
      end
      case pool.type
      when .bitmask?     then io << " bitmask"
      when .random?      then io << " random"
      when .source_hash? then io << " source-hash 0x" << pool.key.each_slice(4).map { |word| IO::ByteFormat::SystemEndian.decode(UInt32, Bytes.new(word.to_unsafe, 4)).to_s(16).rjust(8, '0') }.join
      when .round_robin? then io << " round-robin"
      end
      io << " sticky-address" if pool.sticky_address?
      io << " static-port" if kind.nat? && low == 0 && high == 0
    end
  end
end
