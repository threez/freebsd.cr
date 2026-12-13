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
    definition.validate!
    Transaction.new.run(anchor, definition)
    definition
  end

  # Removes all rules of `anchor` (and its inline anchors' rules stay
  # until they are flushed themselves). With `tables: true` the anchor's
  # tables go as well.
  def self.flush(anchor : String = "", tables : Bool = false) : Nil
    Transaction.new.run(anchor, Definition.new)
    if tables
      Table.all(anchor).each(&.destroy)
    end
  end

  # The rules of `anchor`, in evaluation order (scrub, nat, binat, rdr, then
  # filter rules), with their counters. `ruleset:` reads only one rule set.
  def self.rules(anchor : String = "", ruleset : Ruleset? = nil, clear_counters : Bool = false) : Array(Rule)
    sets = ruleset ? [ruleset] : [Ruleset::Scrub, Ruleset::Nat, Ruleset::Binat, Ruleset::Rdr, Ruleset::Filter]
    rules = [] of Rule
    sets.each { |set| rules.concat(read_ruleset(anchor, set, clear_counters)) }
    rules
  end

  # The anchors directly below `anchor` (names, not paths). Raises
  # `NotFoundError` if `anchor` does not exist.
  def self.anchors(anchor : String = "") : Array(String)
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

  # Resets the counters of every rule.
  def self.clear_rule_counters : Nil
    ioctl("DIOCCLRRULECTRS", IOC::DIOCCLRRULECTRS, nil)
  end

  private def self.read_ruleset(anchor : String, ruleset : Ruleset, clear_counters : Bool) : Array(Rule)
    request = LibPF::PfiocRule.new
    copy_name(request.anchor.to_unsafe, LibPF::MAXPATHLEN, anchor, "anchor")
    request.rule_action = ruleset.action.value
    errno = ioctl("DIOCGETRULES", IOC::DIOCGETRULES, pointerof(request), {Errno::EINVAL})
    if errno
      raise NotFoundError.new("DIOCGETRULES", "no anchor #{anchor.inspect}", errno) unless anchor.empty?
      raise Error.from_errno("DIOCGETRULES", errno)
    end
    ticket = request.ticket
    Array(Rule).new(request.nr) do |index|
      input = NVList::Builder.new
      begin
        input.string("anchor", anchor)
        input.number("ruleset", ruleset.action.value.to_u64)
        input.number("ticket", ticket.to_u64)
        input.number("nr", index.to_u64)
        input.bool("clear_counter", true) if clear_counters
        rule = nv_ioctl("DIOCGETRULENV", IOC::DIOCGETRULENV, input) do |reply|
          call = reply.read_string?("anchor_call")
          Rule.from_nv(reply.read_nvlist("rule"), call)
        end
        read_pool(rule, anchor, ticket, index.to_u32) if rule.action.nat? || rule.action.rdr? || rule.action.binat? || !rule.route.none?
        rule
      ensure
        input.close
      end
    end
  end

  # Reads the addresses of a rule's pools through pf's netlink family,
  # which (unlike the ioctls) can select the pool: the redirection pool
  # holds the targets of nat, rdr and binat rules, the route pool those of
  # route-to, reply-to and dup-to.
  private def self.read_pool(rule : Rule, anchor : String, ticket : UInt32, nr : UInt32) : Nil
    which = rule.route.none? ? K::PF_RDR : K::PF_RT
    family_id = Netlink.family_id("pfctl")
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
    rule.pool.addresses = addresses
  end

  # :nodoc:
  # One DIOCXBEGIN … DIOCXCOMMIT transaction over the rule sets (and
  # tables) of an anchor and its inline anchors.
  class Transaction
    RULESETS = [Ruleset::Scrub, Ruleset::Filter, Ruleset::Nat, Ruleset::Binat, Ruleset::Rdr]

    @elements = [] of LibPF::PfiocTransE

    def run(anchor : String, definition : Definition) : Nil
      plan = [] of {String, Definition}
      collect(anchor, definition, plan)
      plan.each do |(path, d)|
        RULESETS.each { |set| element(set.value.to_i32, path) }
        element(K::PF_RULESET_TABLE, path) unless d.tables.empty?
      end
      PF.ioctl("DIOCXBEGIN", IOC::DIOCXBEGIN, trans_pointer)
      begin
        plan.each { |(path, d)| fill(path, d) }
        PF.ioctl("DIOCXCOMMIT", IOC::DIOCXCOMMIT, trans_pointer)
      rescue ex
        PF.ioctl("DIOCXROLLBACK", IOC::DIOCXROLLBACK, trans_pointer, Errno.values) rescue nil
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
      begin_addrs = LibPF::PfiocPooladdr.new
      PF.ioctl("DIOCBEGINADDRS", IOC::DIOCBEGINADDRS, pointerof(begin_addrs))
      pool_ticket = begin_addrs.ticket
      rule.pool.addresses.each do |entry|
        request = LibPF::PfiocPooladdr.new
        request.ticket = pool_ticket
        family = entry.address.family
        family = rule.family if family.unspec? && entry.address.kind.network?
        request.af = family.value
        PF.copy_name(request.anchor.to_unsafe, LibPF::MAXPATHLEN, path, "anchor")
        pooladdr = LibPF::PfPooladdr.new
        pooladdr.addr = entry.address.to_c_wrap(rule.family)
        PF.copy_name(pooladdr.ifname.to_unsafe, LibPF::IFNAMSIZ, entry.interface || "", "interface")
        request.addr = pooladdr
        PF.ioctl("DIOCADDADDR", IOC::DIOCADDADDR, pointerof(request))
      end
      input = NVList::Builder.new
      begin
        input.number("ticket", ticket(rule.ruleset.value.to_i32, path).to_u64)
        input.number("pool_ticket", pool_ticket.to_u64)
        input.string("anchor", path)
        input.string("anchor_call", rule.anchor_call || "")
        input.nvlist("rule") { |child| rule.to_nv(child) }
        PF.nv_ioctl("DIOCADDRULENV", IOC::DIOCADDRULENV, input)
      rescue ex : Error
        errno = ex.errno
        raise ex unless errno
        raise Error.from_errno("DIOCADDRULENV", errno, rule.to_s)
      ensure
        input.close
      end
    end
  end
end
