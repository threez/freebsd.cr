module FreeBSD::PF
  # Builds a rule set with the DSL without loading it (see `Definition`).
  # Raises `RuleError` for rules pfctl would refuse.
  def self.ruleset(&) : Definition
    definition = Definition.new
    with definition yield definition
    definition.validate!
  end

  # Replaces the rules (and the tables the block defines) of `anchor`
  # atomically, like `pfctl -a anchor -f file`. The main rule set is
  # `anchor: ""`; replacing it replaces the whole firewall, so most
  # programs load their rules into an anchor that the main rule set calls
  # (`anchor "myapp/*"` in pf.conf).
  #
  # ```
  # FreeBSD::PF.load(anchor: "myapp") do
  #   table "blocklist", persist: true
  #   block :in, quick: true, from: "<blocklist>"
  #   pass :in, proto: :tcp, to: "(em0)", port: [80, 443]
  # end
  # ```
  def self.load(anchor : String = "", &) : Definition
    definition = Definition.new
    with definition yield definition
    load(definition, anchor: anchor)
  end

  # Loads a `Definition` built earlier.
  def self.load(definition : Definition, anchor : String = "") : Definition
    check_anchor!(anchor, allow_empty: true)
    definition.validate!
    Transaction.new.run(anchor, definition)
    definition
  end

  # Removes all rules of `anchor` (and its inline anchors' rules stay
  # until they are flushed themselves). With `tables: true` the anchor's
  # tables go as well.
  #
  # The anchor is required, and `""` (the main rule set, i.e. the whole
  # firewall) is refused unless you say `main: true`, so an empty variable
  # cannot flush everything by accident.
  def self.flush(anchor : String, tables : Bool = false, main : Bool = false) : Nil
    if anchor.empty? && !main
      raise InvalidError.new("anchor", "PF.flush of the main rule set (anchor \"\") needs main: true")
    end
    check_anchor!(anchor, allow_empty: main)
    Transaction.new.run(anchor, Definition.new)
    if tables
      Table.all(anchor).each(&.destroy)
    end
  end

  # The rules of `anchor`, in evaluation order (scrub, nat, binat, rdr, then
  # filter rules), with their counters. `ruleset:` reads only one rule set.
  def self.rules(anchor : String = "", ruleset : Ruleset? = nil, clear_counters : Bool = false) : Array(Rule)
    check_anchor!(anchor, allow_empty: true)
    sets = ruleset ? [ruleset] : [Ruleset::Scrub, Ruleset::Nat, Ruleset::Binat, Ruleset::Rdr, Ruleset::Filter]
    rules = [] of Rule
    sets.each { |set| rules.concat(read_ruleset(anchor, set, clear_counters)) }
    rules
  end

  # The anchors directly below `anchor` (names, not paths). Raises
  # `NotFoundError` if `anchor` does not exist.
  def self.anchors(anchor : String = "") : Array(String)
    check_anchor!(anchor, allow_empty: true)
    request = LibPF::PfiocRuleset.new
    copy_name(request.path.to_unsafe, LibPF::MAXPATHLEN, anchor, "anchor")
    errno = ioctl("DIOCGETRULESETS", IOC::DIOCGETRULESETS, pointerof(request), {Errno::ENOENT, Errno::EINVAL})
    raise NotFoundError.new("DIOCGETRULESETS", "no anchor #{anchor.inspect}", errno) if errno
    count = request.nr
    Array(String).new(count) do |index|
      item = LibPF::PfiocRuleset.new
      copy_name(item.path.to_unsafe, LibPF::MAXPATHLEN, anchor, "anchor")
      item.nr = index.to_u32
      ioctl("DIOCGETRULESET", IOC::DIOCGETRULESET, pointerof(item))
      read_name(item.name.to_unsafe, LibPF::PF_ANCHOR_NAME_SIZE)
    end
  end

  # Every anchor below `anchor`, recursively, as paths (`"myapp"`,
  # `"myapp/web"`).
  def self.anchor_paths(anchor : String = "") : Array(String)
    anchors(anchor).flat_map do |name|
      path = anchor.empty? ? name : "#{anchor}/#{name}"
      [path] + anchor_paths(path)
    end
  end

  # True when the anchor exists (has rules, tables or child anchors).
  def self.anchor?(anchor : String) : Bool
    anchors(anchor)
    true
  rescue NotFoundError
    false
  end

  # True when the main rule set calls *anchor* (an `anchor`, `nat-anchor`,
  # `rdr-anchor` or `binat-anchor` rule naming it, or `"anchor/*"`). Rules in
  # an anchor nobody calls are loaded but never evaluated, so a program that
  # owns an anchor can check this after loading it.
  def self.anchor_called?(anchor : String) : Bool
    check_anchor!(anchor)
    rules("").any? do |rule|
      call = rule.anchor_call
      !call.nil? && (call == anchor || call == "#{anchor}/*")
    end
  end

  # Resets the counters of every rule.
  def self.clear_rule_counters : Nil
    ioctl("DIOCCLRRULECTRS", IOC::DIOCCLRRULECTRS, nil)
  end

  private def self.read_ruleset(anchor : String, ruleset : Ruleset, clear_counters : Bool) : Array(Rule)
    family_id = Netlink.family_id("pfctl")
    body = IO::Memory.new
    Netlink.attr_string(body, Netlink::PF_GR_ANCHOR, anchor)
    Netlink.attr_u8(body, Netlink::PF_GR_ACTION, ruleset.action.value)
    count = ticket = 0_u32
    begin
      Netlink.request(family_id, Netlink::PFNL_CMD_GETRULES, 0, body.to_slice) do |attrs|
        count = Netlink.find(attrs, Netlink::PF_GR_NR).try(&.u32) || 0_u32
        ticket = Netlink.find(attrs, Netlink::PF_GR_TICKET).try(&.u32) || 0_u32
      end
    rescue ex : InvalidError | NotFoundError
      raise NotFoundError.new("PFNL_CMD_GETRULES", "no anchor #{anchor.inspect}", ex.errno) unless anchor.empty?
      raise ex
    end
    Array(Rule).new(count) do |index|
      request = IO::Memory.new
      Netlink.attr_string(request, Netlink::PF_GR_ANCHOR, anchor)
      Netlink.attr_u8(request, Netlink::PF_GR_ACTION, ruleset.action.value)
      Netlink.attr_u32(request, Netlink::PF_GR_NR, index.to_u32)
      Netlink.attr_u32(request, Netlink::PF_GR_TICKET, ticket)
      Netlink.attr_u8(request, Netlink::PF_GR_CLEAR, 1_u8) if clear_counters
      rule = nil
      Netlink.request(family_id, Netlink::PFNL_CMD_GETRULE, 0, request.to_slice) do |attrs|
        rule = Rule.from_nl(attrs)
      end
      rule = rule || raise SystemError.new("PFNL_CMD_GETRULE", "no reply for rule #{index} of #{anchor.inspect}")
      rule.kernel_read_pools.each do |(which, pool)|
        pool.addresses = read_pool(family_id, rule, anchor, ticket, index.to_u32, which)
      end
      rule
    end
  end

  # Reads the addresses of one of a rule's pools (`which`: `PF_RDR`,
  # `PF_NAT` or `PF_RT`) through pf's netlink family.
  private def self.read_pool(family_id : UInt16, rule : Rule, anchor : String, ticket : UInt32, nr : UInt32,
                             which : Int32) : Array(PoolAddress)
    request = ->(index : UInt32?) do
      body = IO::Memory.new
      Netlink.attr_string(body, Netlink::PF_AA_ANCHOR, anchor)
      Netlink.attr_u32(body, Netlink::PF_AA_TICKET, ticket)
      Netlink.attr_u8(body, Netlink::PF_AA_R_ACTION, rule.action.value)
      Netlink.attr_u32(body, Netlink::PF_AA_R_NUM, nr)
      Netlink.attr_u32(body, Netlink::PF_AA_WHICH, which.to_u32)
      Netlink.attr_u32(body, Netlink::PF_AA_NR, index) if index
      body.to_slice
    end
    count = 0_u32
    Netlink.request(family_id, Netlink::PFNL_CMD_GET_ADDRS, 0, request.call(nil)) do |attrs|
      attrs.each { |attr| count = attr.u32 if attr.type == Netlink::PF_AA_NR }
    end
    addresses = [] of PoolAddress
    count.times do |index|
      Netlink.request(family_id, Netlink::PFNL_CMD_GET_ADDR, 0, request.call(index.to_u32)) do |attrs|
        af = attrs.find { |attr| attr.type == Netlink::PF_AA_AF }.try(&.u8) || 0_u8
        pooladdr = attrs.find { |attr| attr.type == Netlink::PF_AA_ADDR }
        next unless pooladdr
        fields = pooladdr.nested
        wrap = fields.find { |attr| attr.type == Netlink::PF_PA_ADDR }
        ifname = fields.find { |attr| attr.type == Netlink::PF_PA_IFNAME }.try(&.string) || ""
        family = Family.from_value?(af) || Family::Unspec
        family = rule.family if family.unspec?
        address = wrap ? Address.from_nl(wrap.nested, family) : Address.any
        addresses << PoolAddress.new(address, ifname.empty? ? nil : ifname)
      end
    end
    addresses
  end

  # :nodoc:
  # One DIOCXBEGIN … DIOCXCOMMIT transaction over the rule sets (and
  # tables) of an anchor and its inline anchors.
  class Transaction
    RULESETS = [Ruleset::Scrub, Ruleset::Filter, Ruleset::Nat, Ruleset::Binat, Ruleset::Rdr]

    @elements = [] of LibPF::PfiocTransE

    def run(anchor : String, definition : Definition) : Nil
      # The tickets belong to the descriptor that began the transaction.
      PF.with_device { run_on_device(anchor, definition) }
    end

    private def run_on_device(anchor : String, definition : Definition) : Nil
      plan = [] of {String, Definition}
      collect(anchor, definition, plan)
      plan.each do |(path, scoped)|
        RULESETS.each { |set| element(set.value.to_i32, path) }
        element(K::PF_RULESET_ETH, path)
        element(K::PF_RULESET_TABLE, path) unless scoped.tables.empty?
      end
      PF.ioctl("DIOCXBEGIN", IOC::DIOCXBEGIN, trans_pointer)
      begin
        plan.each { |(path, scoped)| fill(path, scoped) }
        PF.ioctl("DIOCXCOMMIT", IOC::DIOCXCOMMIT, trans_pointer)
      rescue ex
        # The original failure is what the caller needs; a failed rollback
        # (the inactive set stays allocated until the next DIOCXBEGIN) is
        # recorded in `Error#rollback_errno` instead of being dropped.
        begin
          rollback_errno = PF.ioctl("DIOCXROLLBACK", IOC::DIOCXROLLBACK, trans_pointer, Errno.values)
        rescue error
          rollback_errno = error.as?(Error).try(&.errno) || Errno::EIO
        end
        ex.rollback_errno = rollback_errno if rollback_errno && ex.is_a?(Error)
        raise ex
      end
    end

    private def collect(path : String, definition : Definition, plan : Array({String, Definition})) : Nil
      plan << {path, definition}
      definition.anchors.each do |name, child|
        collect(path.empty? ? name : "#{path}/#{name}", child, plan)
      end
    end

    private def element(rs_num : Int32, path : String) : Nil
      entry = LibPF::PfiocTransE.new
      entry.rs_num = rs_num
      PF.copy_name(entry.anchor.to_unsafe, LibPF::MAXPATHLEN, path, "anchor")
      @elements << entry
    end

    @trans = LibPF::PfiocTrans.new

    private def trans_pointer : LibPF::PfiocTrans*
      @trans.size = @elements.size
      @trans.esize = sizeof(LibPF::PfiocTransE)
      @trans.array = @elements.to_unsafe
      pointerof(@trans)
    end

    private def ticket(rs_num : Int32, path : String) : UInt32
      @elements.each do |entry|
        if entry.rs_num == rs_num && PF.read_name(entry.anchor.to_unsafe, LibPF::MAXPATHLEN) == path
          return entry.ticket
        end
      end
      raise SystemError.new("DIOCXBEGIN", "no ticket for rule set #{rs_num} of #{path.inspect}")
    end

    private def fill(path : String, definition : Definition) : Nil
      table_ticket = definition.tables.empty? ? 0_u32 : ticket(K::PF_RULESET_TABLE, path)
      definition.tables.each { |table| define_table(path, table, table_ticket) }
      definition.rules.each { |rule| add_rule(path, rule) }
      definition.ether_rules.each { |rule| add_ether_rule(path, rule) }
    end

    private def add_ether_rule(path : String, rule : EtherRule) : Nil
      input = NVList::Builder.new
      begin
        input.number("ticket", ticket(K::PF_RULESET_ETH, path).to_u64)
        PF.nv_string(input, "anchor", path)
        PF.nv_string(input, "anchor_call", rule.anchor_call || "")
        rule.to_nv(input)
        PF.nv_ioctl("DIOCADDETHRULE", IOC::DIOCADDETHRULE, input)
      rescue ex : Error
        errno = ex.errno
        raise ex unless errno
        raise Error.from_errno("DIOCADDETHRULE", errno, rule.to_s)
      ensure
        input.close
      end
    end

    private def define_table(path : String, table : TableSpec, ticket : UInt32) : Nil
      entries = table.addresses.map(&.to_c)
      io = LibPF::PfiocTable.new
      io.table = Table.c_table(table.name, path, table.flags)
      io.buffer = entries.to_unsafe.as(Void*)
      io.esize = sizeof(LibPF::PfrAddr)
      io.size = entries.size
      io.ticket = ticket
      io.flags = K::PFR_FLAG_ADDRSTOO
      PF.ioctl("DIOCRINADEFINE", IOC::DIOCRINADEFINE, pointerof(io))
    end

    private def add_rule(path : String, rule : Rule) : Nil
      family_id = Netlink.family_id("pfctl")
      pool_ticket = 0_u32
      Netlink.request(family_id, Netlink::PFNL_CMD_BEGIN_ADDRS, FreeBSD::Netlink::NLM_F_ACK, Bytes.empty) do |attrs|
        pool_ticket = Netlink.find(attrs, Netlink::PF_BA_TICKET).try(&.u32) || 0_u32
      end
      rule.kernel_pools.each do |(which, pool)|
        pool.addresses.each do |entry|
          family = entry.address.family
          family = rule.family if family.unspec? && entry.address.kind.network?
          family = rule.af_to if which == K::PF_NAT && !rule.af_to.unspec? && family.unspec?
          body = IO::Memory.new
          Netlink.attr_u32(body, Netlink::PF_AA_TICKET, pool_ticket)
          Netlink.attr_u8(body, Netlink::PF_AA_AF, family.value)
          Netlink.attr_string(body, Netlink::PF_AA_ANCHOR, path)
          Netlink.nested(body, Netlink::PF_AA_ADDR) do |pooladdr|
            entry.address.to_nl(pooladdr, Netlink::PF_PA_ADDR, family)
            Netlink.attr_string(pooladdr, Netlink::PF_PA_IFNAME, entry.interface || "")
          end
          Netlink.attr_u32(body, Netlink::PF_AA_WHICH, which.to_u32)
          Netlink.request(family_id, Netlink::PFNL_CMD_ADD_ADDR, FreeBSD::Netlink::NLM_F_ACK, body.to_slice) { }
        end
      end
      body = IO::Memory.new
      Netlink.attr_u32(body, Netlink::PF_ART_TICKET, ticket(rule.ruleset.value.to_i32, path))
      Netlink.attr_u32(body, Netlink::PF_ART_POOL_TICKET, pool_ticket)
      Netlink.attr_string(body, Netlink::PF_ART_ANCHOR, path)
      Netlink.attr_string(body, Netlink::PF_ART_ANCHOR_CALL, rule.anchor_call || "")
      Netlink.nested(body, Netlink::PF_ART_RULE) { |child| rule.to_nl(child) }
      begin
        Netlink.request(family_id, Netlink::PFNL_CMD_ADDRULE, FreeBSD::Netlink::NLM_F_ACK, body.to_slice) { }
      rescue ex : Error
        errno = ex.errno
        raise ex unless errno
        raise Error.from_errno("PFNL_CMD_ADDRULE", errno, rule.to_s)
      end
    end
  end
end
