module FreeBSD::PF
  # An entry of a table: a host or network, optionally negated
  # (`"192.0.2.1"`, `"10.0.0.0/8"`, `"!10.1.0.0/16"`, `"2001:db8::/32"`).
  struct TableAddress
    getter family : Family
    getter bytes : Bytes
    getter prefix : UInt8
    getter? negated : Bool

    def initialize(@family : Family, bytes : Bytes, @prefix : UInt8, @negated : Bool = false)
      @bytes = Address.pad16(bytes)
    end

    def self.parse(value : TableAddress) : TableAddress
      value
    end

    def self.parse(value : Socket::IPAddress) : TableAddress
      parse(value.address)
    end

    def self.parse(value : String) : TableAddress
      text = value.strip
      negated = text.starts_with?('!')
      text = text.lchop('!').strip
      ip, slash, bits_text = text.partition('/')
      family, bytes = Address.parse_ip(ip, value)
      max = family.inet? ? 32 : 128
      bits = slash.empty? ? max : (bits_text.to_i? || -1)
      raise ArgumentError.new("bad prefix length in #{value.inspect}") unless 0 <= bits <= max
      new(family, bytes, bits.to_u8, negated)
    end

    # True for a single host (/32 or /128).
    def host? : Bool
      @prefix == (@family.inet? ? 32 : 128)
    end

    def to_s(io : IO) : Nil
      io << '!' if @negated
      io << Address.format_ip(@bytes, @family)
      io << '/' << @prefix unless host?
    end

    def inspect(io : IO) : Nil
      io << "#<FreeBSD::PF::TableAddress " << self << '>'
    end

    # :nodoc:
    def to_c : LibPF::PfrAddr
      entry = LibPF::PfrAddr.new
      entry.addr.to_unsafe.copy_from(@bytes.to_unsafe, 16)
      entry.af = @family.value
      entry.net = @prefix
      entry.neg = @negated ? 1_u8 : 0_u8
      entry
    end

    # :nodoc:
    def self.from_c(entry : LibPF::PfrAddr) : TableAddress
      bytes = Bytes.new(16)
      bytes.copy_from(entry.addr.to_unsafe, 16)
      family = Family.from_value?(entry.af) || Family::Inet
      bytes.fill(0_u8, 4, 12) if family.inet?
      new(family, bytes, entry.net, entry.neg != 0)
    end

    def ==(other : TableAddress) : Bool
      @family == other.family && @prefix == other.prefix && @negated == other.negated? &&
        (@family.inet? ? @bytes[0, 4] == other.bytes[0, 4] : @bytes == other.bytes)
    end

    def hash(hasher)
      hasher = @family.hash(hasher)
      hasher = @prefix.hash(hasher)
      @bytes[0, @family.inet? ? 4 : 16].hash(hasher)
    end
  end

  # Packet and byte counters of a table or table entry.
  record Counters, packets : UInt64, bytes : UInt64

  # Statistics of a table (`pfctl -t name -T show -v`).
  record TableStats,
    name : String,
    anchor : String,
    flags : UInt32,
    # number of entries
    count : Int32,
    # [direction][Block, Pass, XPass] counters; XPass counts packets passed
    # by a rule although the address did not match (negated entries)
    blocked_in : Counters, passed_in : Counters, xpassed_in : Counters,
    blocked_out : Counters, passed_out : Counters, xpassed_out : Counters,
    # lookups that matched / did not match an entry
    matches : UInt64, misses : UInt64,
    cleared_at : Time,
    rule_references : Int32, anchor_references : Int32

  # Statistics of one table entry (`pfctl -T show -v`).
  record AddressStats,
    address : TableAddress,
    blocked_in : Counters, passed_in : Counters,
    blocked_out : Counters, passed_out : Counters,
    cleared_at : Time

  # A pf table: a set of addresses rules refer to as `<name>`, changed at
  # run time without reloading rules (`pfctl -t name -T add/delete/…`).
  class Table
    getter name : String
    getter anchor : String
    getter flags : UInt32

    def initialize(@name : String, @anchor : String = "", @flags : UInt32 = 0_u32)
      Address.valid_table_name!(@name)
    end

    # Tables of `anchor` (the main rule set by default); `all: true` lists
    # the tables of every anchor.
    def self.all(anchor : String = "", all : Bool = false) : Array(Table)
      filter = LibPF::PfrTable.new
      PF.copy_name(filter.anchor.to_unsafe, LibPF::MAXPATHLEN, anchor, "anchor")
      entries = fetch("DIOCRGETTABLES", IOC::DIOCRGETTABLES, filter, LibPF::PfrTable, all ? K::PFR_FLAG_ALLRSETS : 0)
      entries.map do |entry|
        Table.new(PF.read_name(entry.name.to_unsafe, LibPF::PF_TABLE_NAME_SIZE),
          PF.read_name(entry.anchor.to_unsafe, LibPF::MAXPATHLEN), entry.flags)
      end.select(&.active?)
    rescue NotFoundError | InvalidError # the anchor does not exist (yet)
      [] of Table
    end

    # The table `name` of `anchor`, or nil.
    def self.find?(name : String, anchor : String = "") : Table?
      all(anchor).find { |table| table.name == name.lchop('<').rchop('>') }
    end

    def self.find(name : String, anchor : String = "") : Table
      find?(name, anchor) || raise NotFoundError.new("DIOCRGETTABLES", "no table <#{name}>#{anchor.empty? ? "" : " in anchor #{anchor}"}")
    end

    def self.exists?(name : String, anchor : String = "") : Bool
      !find?(name, anchor).nil?
    end

    # Creates a table (like `pfctl -t name -T add`, which makes it
    # persistent: a table without rules referring to it disappears unless
    # it persists). Raises `ExistsError` if it exists.
    def self.create(name : String, addresses = [] of String, *, anchor : String = "",
                    persist : Bool = true, const : Bool = false, counters : Bool = false) : Table
      name = name.lchop('<').rchop('>')
      flags = 0_u32
      flags |= K::PFR_TFLAG_PERSIST if persist
      flags |= K::PFR_TFLAG_CONST if const
      flags |= K::PFR_TFLAG_COUNTERS if counters
      list = addresses.map { |entry| TableAddress.parse(entry) }
      entry = c_table(name, anchor, flags)
      io = LibPF::PfiocTable.new
      io.buffer = pointerof(entry).as(Void*)
      io.esize = sizeof(LibPF::PfrTable)
      io.size = 1
      PF.ioctl("DIOCRADDTABLES", IOC::DIOCRADDTABLES, pointerof(io))
      raise ExistsError.new("DIOCRADDTABLES", "table <#{name}> exists") if io.nadd == 0
      table = Table.new(name, anchor, flags | K::PFR_TFLAG_ACTIVE)
      table.add(list) unless list.empty?
      table
    end

    # Removes the table (rules referring to it keep an empty one).
    def destroy : Nil
      entry = Table.c_table(@name, @anchor, 0_u32)
      io = LibPF::PfiocTable.new
      io.buffer = pointerof(entry).as(Void*)
      io.esize = sizeof(LibPF::PfrTable)
      io.size = 1
      PF.ioctl("DIOCRDELTABLES", IOC::DIOCRDELTABLES, pointerof(io))
      raise NotFoundError.new("DIOCRDELTABLES", "no table <#{@name}>") if io.ndel == 0
    end

    def persist? : Bool
      @flags & K::PFR_TFLAG_PERSIST != 0
    end

    def const? : Bool
      @flags & K::PFR_TFLAG_CONST != 0
    end

    def counters? : Bool
      @flags & K::PFR_TFLAG_COUNTERS != 0
    end

    def active? : Bool
      @flags & K::PFR_TFLAG_ACTIVE != 0
    end

    # True when rules refer to the table.
    def referenced? : Bool
      @flags & (K::PFR_TFLAG_REFERENCED | K::PFR_TFLAG_REFDANCHOR) != 0
    end

    # Makes the table persist (or not) without rules referring to it.
    def persist=(value : Bool) : Bool
      set_flag(K::PFR_TFLAG_PERSIST, value)
      value
    end

    # Makes the table read-only (or writable again).
    def const=(value : Bool) : Bool
      set_flag(K::PFR_TFLAG_CONST, value)
      value
    end

    private def set_flag(flag : Int, value : Bool) : Nil
      io = table_io
      entry = Table.c_table(@name, @anchor, 0_u32)
      io.buffer = pointerof(entry).as(Void*)
      io.esize = sizeof(LibPF::PfrTable)
      io.size = 1
      if value
        io.size2 = flag # pfrio_setflag
      else
        io.nadd = flag # pfrio_clrflag
      end
      PF.ioctl("DIOCRSETTFLAGS", IOC::DIOCRSETTFLAGS, pointerof(io))
      @flags = value ? (@flags | flag) : (@flags & ~flag.to_u32)
    end

    # The entries of the table.
    def addresses : Array(TableAddress)
      io = table_io
      Table.fetch_into("DIOCRGETADDRS", IOC::DIOCRGETADDRS, io, LibPF::PfrAddr).map { |entry| TableAddress.from_c(entry) }
    end

    # Number of entries.
    def size : Int32
      stats.count
    end

    # Adds entries; returns how many were new.
    def add(*addresses) : Int32
      add(addresses.to_a)
    end

    def add(addresses : Array) : Int32
      change("DIOCRADDADDRS", IOC::DIOCRADDADDRS, addresses).nadd
    end

    # Removes entries; returns how many were there.
    def delete(*addresses) : Int32
      delete(addresses.to_a)
    end

    def delete(addresses : Array) : Int32
      change("DIOCRDELADDRS", IOC::DIOCRDELADDRS, addresses).ndel
    end

    # Replaces all entries; returns {added, deleted, changed}.
    def replace(addresses : Array) : {Int32, Int32, Int32}
      io = change("DIOCRSETADDRS", IOC::DIOCRSETADDRS, addresses)
      {io.nadd, io.ndel, io.nchange}
    end

    # Removes all entries; returns how many there were.
    def clear : Int32
      io = table_io
      PF.ioctl("DIOCRCLRADDRS", IOC::DIOCRCLRADDRS, pointerof(io))
      io.ndel
    end

    # True when the host matches the table (longest prefix match, so a
    # host inside a listed network matches, and a negated entry does not).
    def includes?(address : String | Socket::IPAddress | TableAddress) : Bool
      entry = TableAddress.parse(address)
      raise ArgumentError.new("includes? takes a host, not the network #{entry}") unless entry.host?
      c = entry.to_c
      io = table_io
      io.buffer = pointerof(c).as(Void*)
      io.esize = sizeof(LibPF::PfrAddr)
      io.size = 1
      PF.ioctl("DIOCRTSTADDRS", IOC::DIOCRTSTADDRS, pointerof(io))
      io.nadd > 0 # pfrio_nmatch
    end

    # Counters of the table.
    def stats : TableStats
      filter = Table.c_table(@name, @anchor, 0_u32)
      entries = Table.fetch("DIOCRGETTSTATS", IOC::DIOCRGETTSTATS, filter, LibPF::PfrTstats, 0)
      entry = entries.find { |e| PF.read_name(e.table.name.to_unsafe, LibPF::PF_TABLE_NAME_SIZE) == @name } ||
              raise NotFoundError.new("DIOCRGETTSTATS", "no table <#{@name}>")
      counters = ->(dir : Int32, op : Int32) { Counters.new(entry.packets[dir * 3 + op], entry.bytes[dir * 3 + op]) }
      TableStats.new(@name, @anchor, entry.table.flags, entry.cnt,
        counters.call(0, 0), counters.call(0, 1), counters.call(0, 2),
        counters.call(1, 0), counters.call(1, 1), counters.call(1, 2),
        entry.match, entry.nomatch, Time.unix(entry.tzero), entry.refcnt[0], entry.refcnt[1])
    end

    # Per-entry counters (recorded only for tables with `counters: true`).
    def address_stats : Array(AddressStats)
      io = table_io
      Table.fetch_into("DIOCRGETASTATS", IOC::DIOCRGETASTATS, io, LibPF::PfrAstats).map do |entry|
        AddressStats.new(TableAddress.from_c(entry.addr),
          Counters.new(entry.packets[0], entry.bytes[0]), Counters.new(entry.packets[1], entry.bytes[1]),
          Counters.new(entry.packets[2], entry.bytes[2]), Counters.new(entry.packets[3], entry.bytes[3]),
          Time.unix(entry.tzero))
      end
    end

    # Resets the counters of the table.
    def clear_stats : Nil
      entry = Table.c_table(@name, @anchor, 0_u32)
      io = LibPF::PfiocTable.new
      io.buffer = pointerof(entry).as(Void*)
      io.esize = sizeof(LibPF::PfrTable)
      io.size = 1
      PF.ioctl("DIOCRCLRTSTATS", IOC::DIOCRCLRTSTATS, pointerof(io))
    end

    def to_s(io : IO) : Nil
      io << '<' << @name << '>'
    end

    def inspect(io : IO) : Nil
      io << "#<FreeBSD::PF::Table <" << @name << '>'
      io << " anchor=" << @anchor.inspect unless @anchor.empty?
      io << '>'
    end

    private def table_io : LibPF::PfiocTable
      io = LibPF::PfiocTable.new
      io.table = Table.c_table(@name, @anchor, 0_u32)
      io
    end

    private def change(op : String, request : UInt64, addresses : Array) : LibPF::PfiocTable
      entries = addresses.map { |entry| TableAddress.parse(entry).to_c }
      io = table_io
      io.buffer = entries.to_unsafe.as(Void*)
      io.esize = sizeof(LibPF::PfrAddr)
      io.size = entries.size
      PF.ioctl(op, request, pointerof(io))
      io
    end

    # :nodoc:
    def self.c_table(name : String, anchor : String, flags : UInt32) : LibPF::PfrTable
      entry = LibPF::PfrTable.new
      PF.copy_name(entry.name.to_unsafe, LibPF::PF_TABLE_NAME_SIZE, name, "table name")
      PF.copy_name(entry.anchor.to_unsafe, LibPF::MAXPATHLEN, anchor, "anchor")
      entry.flags = flags
      entry
    end

    # :nodoc:
    # Calls a "get" ioctl whose filter is a pfr_table, growing the buffer
    # until everything fits (the kernel reports the size it needs).
    def self.fetch(op : String, request : UInt64, filter : LibPF::PfrTable, type : T.class, flags : Int) : Array(T) forall T
      io = LibPF::PfiocTable.new
      io.table = filter
      io.flags = flags
      fetch_into(op, request, io, type)
    end

    # :nodoc:
    def self.fetch_into(op : String, request : UInt64, io : LibPF::PfiocTable, type : T.class) : Array(T) forall T
      capacity = 64
      round = 0
      loop do
        round += 1
        buffer = Slice(T).new(capacity) { T.new }
        io.buffer = buffer.to_unsafe.as(Void*)
        io.esize = sizeof(T)
        io.size = capacity
        PF.ioctl(op, request, pointerof(io))
        if io.size > capacity
          capacity = PF.grow_capacity(op, io.size, sizeof(T), round)
          next
        end
        return buffer[0, io.size].to_a
      end
    end
  end
end
