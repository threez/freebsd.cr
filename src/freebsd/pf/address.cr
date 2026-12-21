module FreeBSD::PF
  # Address family of a rule, address or state.
  enum Family : UInt8
    Unspec =  0
    Inet   =  2
    Inet6  = 28

    # `"inet"`, `"inet6"` or `nil`.
    def keyword : String?
      case self
      in .inet?   then "inet"
      in .inet6?  then "inet6"
      in .unspec? then nil
      end
    end
  end

  # An address as pf.conf writes it: `any`, a host or network
  # (`10.0.0.1`, `10.0.0.0/8`, `fe80::/10`), a range
  # (`10.0.0.1 - 10.0.0.9`), a table (`<blocklist>`), the addresses of an
  # interface (`(em0)`, `(em0:network)`, `(em0:0)`), `no-route` or
  # `urpf-failed`, optionally negated with `!`.
  #
  # Interface names without parentheses and host names are not accepted:
  # pfctl resolves those once, at load time, which a library should leave
  # to the caller (`Socket::Addrinfo`).
  struct Address
    enum Kind
      Network
      Range
      Interface
      Table
      NoRoute
      UrpfFailed
    end

    # Interface address modifiers (`(em0:network)` …).
    @[Flags]
    enum InterfaceFlags : UInt8
      Network   = 0x01
      Broadcast = 0x02
      Peer      = 0x04
      NoAlias   = 0x08
    end

    ZERO = Bytes.new(16, read_only: true)

    getter kind : Kind
    # The family of the address itself (`Any` for `any`, tables,
    # interfaces, `no-route` and `urpf-failed`).
    getter family : Family
    # Network address or start of a range (16 bytes, IPv4 in the first 4).
    getter bytes : Bytes
    # Netmask or end of a range (16 bytes).
    getter mask : Bytes
    # Interface or table name.
    getter name : String?
    getter interface_flags : InterfaceFlags
    getter? negated : Bool

    def initialize(@kind : Kind, @family : Family = Family::Unspec, bytes : Bytes = ZERO,
                   mask : Bytes = ZERO, @name : String? = nil,
                   @interface_flags : InterfaceFlags = InterfaceFlags::None, @negated : Bool = false)
      @bytes = Address.pad16(bytes)
      @mask = Address.pad16(mask)
    end

    # `any`.
    def self.any : Address
      new(Kind::Network)
    end

    # Parses the pf.conf form (see the type's description). Symbols
    # `:any`, `:no_route` and `:urpf_failed` work too.
    def self.parse(value : Address) : Address
      value
    end

    def self.parse(value : Symbol) : Address
      case value
      when :any         then any
      when :no_route    then new(Kind::NoRoute)
      when :urpf_failed then new(Kind::UrpfFailed)
      else                   raise ArgumentError.new("unknown address #{value.inspect} (use :any, :no_route or :urpf_failed)")
      end
    end

    def self.parse(value : Socket::IPAddress) : Address
      parse(value.address)
    end

    def self.parse(text : String) : Address
      spec = text.strip
      negated = false
      if spec.starts_with?('!')
        negated = true
        spec = spec[1..].lstrip
      end
      address = parse_plain(spec, text)
      negated ? address.negate : address
    end

    private def self.parse_plain(spec : String, original : String) : Address # ameba:disable Metrics/CyclomaticComplexity
      case spec
      when "any", "all"  then return any
      when "no-route"    then return new(Kind::NoRoute)
      when "urpf-failed" then return new(Kind::UrpfFailed)
      end

      if spec.starts_with?('<') && spec.ends_with?('>')
        name = spec[1...-1]
        valid_table_name!(name, original)
        return new(Kind::Table, name: name)
      end

      if spec.starts_with?('(') && spec.ends_with?(')')
        return parse_interface(spec[1...-1], original)
      end

      if spec.includes?(" - ")
        first, last = spec.split(" - ", 2).map(&.strip)
        family, start = parse_ip(first, original)
        family2, stop = parse_ip(last, original)
        raise ArgumentError.new("address range #{original.inspect} mixes inet and inet6") if family != family2
        return new(Kind::Range, family, start, stop)
      end

      ip, slash, bits_text = spec.partition('/')
      family, bytes = parse_ip(ip, original)
      max = family.inet? ? 32 : 128
      bits = max
      unless slash.empty?
        bits = bits_text.to_i? || raise ArgumentError.new("bad netmask in #{original.inspect}")
        raise ArgumentError.new("netmask /#{bits} out of range in #{original.inspect}") unless 0 <= bits <= max
      end
      new(Kind::Network, family, bytes, mask_bytes(bits))
    end

    private def self.parse_interface(inner : String, original : String) : Address
      name, *modifiers = inner.split(':')
      unless name =~ /\A[A-Za-z][A-Za-z0-9_.\-]*\z/
        raise ArgumentError.new("invalid interface name in #{original.inspect}")
      end
      flags = InterfaceFlags::None
      modifiers.each do |modifier|
        flags |= case modifier
                 when "network"   then InterfaceFlags::Network
                 when "broadcast" then InterfaceFlags::Broadcast
                 when "peer"      then InterfaceFlags::Peer
                 when "0"         then InterfaceFlags::NoAlias
                 else                  raise ArgumentError.new("interface #{original.inspect} has bad modifier #{modifier.inspect}")
                 end
      end
      modes = (flags.value & 0x07).to_i
      if modes & (modes - 1) != 0
        raise ArgumentError.new("illegal combination of interface modifiers in #{original.inspect}")
      end
      raise ArgumentError.new("interface name too long: #{name.inspect}") if name.bytesize >= LibPF::IFNAMSIZ
      new(Kind::Interface, name: name, interface_flags: flags)
    end

    # :nodoc:
    def self.valid_table_name!(name : String, original : String = name) : Nil
      if name.empty? || name.bytesize >= LibPF::PF_TABLE_NAME_SIZE || name =~ /[\s<>!]/
        raise ArgumentError.new("invalid table name #{original.inspect}")
      end
    end

    # :nodoc:
    def self.parse_ip(text : String, original : String = text) : {Family, Bytes}
      bytes = Bytes.new(16)
      # inet_pton stops at a NUL, so "1.2.3.4\0junk" would parse as 1.2.3.4.
      raise ArgumentError.new("#{original.inspect} is not an address: it contains a NUL byte") if text.includes?('\0')
      {% if flag?(:freebsd) %}
        if text.includes?(':')
          if LibPF.inet_pton(K::AF_INET6, text, bytes.to_unsafe) == 1
            return {Family::Inet6, bytes}
          end
        elsif LibPF.inet_pton(K::AF_INET, text, bytes.to_unsafe) == 1
          return {Family::Inet, bytes}
        end
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
      if text =~ /\A[A-Za-z][A-Za-z0-9_.\-]*\z/
        raise ArgumentError.new("#{original.inspect} is not an address: write interface addresses as \"(#{text})\"; resolve host names before (Socket::Addrinfo)")
      end
      raise ArgumentError.new("invalid address #{original.inspect}")
    end

    # :nodoc:
    def self.mask_bytes(bits : Int) : Bytes
      mask = Bytes.new(16)
      full, rest = bits.divmod(8)
      full.times { |i| mask[i] = 0xff_u8 }
      mask[full] = (0xff_u8 << (8 - rest)) if rest > 0 && full < 16
      mask
    end

    # :nodoc:
    def self.pad16(bytes : Bytes) : Bytes
      return bytes if bytes.size == 16
      padded = Bytes.new(16)
      padded.copy_from(bytes.to_unsafe, Math.min(bytes.size, 16))
      padded
    end

    # The same address with the negation flipped.
    def negate : Address
      Address.new(@kind, @family, @bytes, @mask, @name, @interface_flags, !@negated)
    end

    # The same address without negation.
    def positive : Address
      @negated ? negate : self
    end

    # True for `any` (an all-zero network).
    def any_address? : Bool
      @kind.network? && @bytes.all?(&.zero?) && @mask.all?(&.zero?)
    end

    # Prefix length of a network (`nil` for other kinds).
    def prefix : Int32?
      return unless @kind.network?
      Address.count_bits(@mask)
    end

    # :nodoc:
    def self.count_bits(mask : Bytes) : Int32
      bits = 0
      mask.each do |byte|
        8.times do |i|
          break unless byte.bit(7 - i) == 1
          bits += 1
        end
      end
      bits
    end

    # pf.conf form, as pfctl prints it. `family` is the rule's family, which
    # pfctl uses to print addresses; it defaults to the address's own.
    def format(io : IO, family : Family = @family) : Nil
      io << "! " if @negated
      family = @family if family.unspec?
      case @kind
      in .network?
        if any_address?
          io << "any"
        else
          io << Address.format_ip(@bytes, family)
          if (bits = prefix) && bits < (family.inet? ? 32 : 128)
            io << '/' << bits
          end
        end
      in .range?
        io << Address.format_ip(@bytes, family) << " - " << Address.format_ip(@mask, family)
      in .table?
        io << '<' << @name << '>'
      in .interface?
        io << '(' << @name
        io << ":network" if @interface_flags.network?
        io << ":broadcast" if @interface_flags.broadcast?
        io << ":peer" if @interface_flags.peer?
        io << ":0" if @interface_flags.no_alias?
        io << ')'
      in .no_route?
        io << "no-route"
      in .urpf_failed?
        io << "urpf-failed"
      end
    end

    def to_s(io : IO) : Nil
      format(io, @family)
    end

    def to_s(family : Family) : String
      String.build { |io| format(io, family) }
    end

    def inspect(io : IO) : Nil
      io << "#<FreeBSD::PF::Address " << to_s << '>'
    end

    # :nodoc:
    def self.format_ip(bytes : Bytes, family : Family) : String
      {% if flag?(:freebsd) %}
        buffer = Bytes.new(64)
        af = family.inet6? ? K::AF_INET6 : K::AF_INET
        if LibPF.inet_ntop(af, bytes.to_unsafe, buffer.to_unsafe.as(LibC::Char*), buffer.size).null?
          "?"
        else
          String.new(buffer.to_unsafe)
        end
      {% else %}
        family.inet6? ? bytes.hexstring : bytes[0, 4].join('.')
      {% end %}
    end

    # :nodoc:
    # Kernel type (`PF_ADDR_*`).
    def kernel_type : UInt8
      case @kind
      in .network?     then K::PF_ADDR_ADDRMASK.to_u8
      in .range?       then K::PF_ADDR_RANGE.to_u8
      in .interface?   then K::PF_ADDR_DYNIFTL.to_u8
      in .table?       then K::PF_ADDR_TABLE.to_u8
      in .no_route?    then K::PF_ADDR_NOROUTE.to_u8
      in .urpf_failed? then K::PF_ADDR_URPFFAILED.to_u8
      end
    end

    # :nodoc:
    # The 32 bytes of the kernel's `pf_addr_wrap.v` union: address and mask,
    # or the interface / table name. `family` adjusts the mask of interface
    # addresses like pfctl does (/32 in an inet rule, /128 otherwise).
    def union_bytes(family : Family) : Bytes
      v = Bytes.new(32)
      case @kind
      when .interface?
        name = @name || ""
        v.copy_from(name.to_unsafe, name.bytesize)
        v[16, 16].copy_from(Address.mask_bytes(family.inet? ? 32 : 128))
      when .table?
        name = @name || ""
        v.copy_from(name.to_unsafe, name.bytesize)
      when .network?, .range?
        v[0, 16].copy_from(@bytes)
        v[16, 16].copy_from(@mask)
      end
      v
    end

    # :nodoc:
    # Writes a kernel `pf_addr_wrap` nvlist.
    def to_wrap_nv(builder : NVList::Builder, family : Family) : Nil
      v = union_bytes(family)
      builder.number("type", kernel_type.to_u64)
      builder.number("iflags", @interface_flags.value.to_u64)
      PF.nv_string(builder, "ifname", @name || "") if @kind.interface?
      PF.nv_string(builder, "tblname", @name || "") if @kind.table?
      # The kernel copies the name first and the addr/mask binaries over it
      # (they share a union), so they must carry the name's bytes.
      builder.nvlist("addr", &.binary("addr", v[0, 16]))
      builder.nvlist("mask", &.binary("addr", v[16, 16]))
    end

    # :nodoc:
    # Reads a kernel `pf_addr_wrap` nvlist; `family` is the rule's.
    def self.from_wrap_nv(pull : NVList::PullParser, family : Family, negated : Bool = false) : Address # ameba:disable Metrics/CyclomaticComplexity
      type = pull.read_number?("type") || 0_u64
      iflags = InterfaceFlags.new((pull.read_number?("iflags") || 0_u64).to_u8)
      bytes = pull.read_nvlist?("addr").try(&.read_binary?("addr")) || ZERO
      mask = pull.read_nvlist?("mask").try(&.read_binary?("addr")) || ZERO
      case type
      when K::PF_ADDR_DYNIFTL
        new(Kind::Interface, name: pull.read_string?("ifname") || "", interface_flags: iflags, negated: negated)
      when K::PF_ADDR_TABLE
        new(Kind::Table, name: pull.read_string?("tblname") || "", negated: negated)
      when K::PF_ADDR_NOROUTE
        new(Kind::NoRoute, negated: negated)
      when K::PF_ADDR_URPFFAILED
        new(Kind::UrpfFailed, negated: negated)
      when K::PF_ADDR_RANGE
        new(Kind::Range, family, bytes, mask, negated: negated)
      else
        zero = bytes.all?(&.zero?) && mask.all?(&.zero?)
        new(Kind::Network, zero ? Family::Unspec : family, bytes, mask, negated: negated)
      end
    end

    # :nodoc:
    # Reads a `pf_addr_wrap` from pf's netlink attributes (PF_AT_*).
    def self.from_nl(attrs : Array(Netlink::Attr), family : Family) : Address # ameba:disable Metrics/CyclomaticComplexity
      get = ->(type : Int32) { attrs.find { |attr| attr.type == type } }
      type = get.call(Netlink::PF_AT_TYPE).try(&.u8) || 0_u8
      flags = InterfaceFlags.new(get.call(Netlink::PF_AT_IFLAGS).try(&.u8) || 0_u8)
      bytes = get.call(Netlink::PF_AT_ADDR).try(&.data) || ZERO
      mask = get.call(Netlink::PF_AT_MASK).try(&.data) || ZERO
      case type
      when K::PF_ADDR_DYNIFTL
        new(Kind::Interface, name: get.call(Netlink::PF_AT_IFNAME).try(&.string) || "", interface_flags: flags)
      when K::PF_ADDR_TABLE
        new(Kind::Table, name: get.call(Netlink::PF_AT_TABLENAME).try(&.string) || "")
      when K::PF_ADDR_NOROUTE    then new(Kind::NoRoute)
      when K::PF_ADDR_URPFFAILED then new(Kind::UrpfFailed)
      when K::PF_ADDR_RANGE      then new(Kind::Range, family, bytes, mask)
      else
        zero = bytes.all?(&.zero?) && mask.all?(&.zero?)
        new(Kind::Network, zero ? Family::Unspec : family, bytes, mask)
      end
    end

    # :nodoc:
    def to_c_wrap(family : Family) : LibPF::PfAddrWrap
      wrap = LibPF::PfAddrWrap.new
      v = union_bytes(family)
      wrap.v.to_unsafe.copy_from(v.to_unsafe, 32)
      wrap.type = kernel_type
      wrap.iflags = @interface_flags.value
      wrap
    end

    # :nodoc:
    def self.from_c_wrap(wrap : LibPF::PfAddrWrap, family : Family) : Address
      v = Bytes.new(32)
      v.copy_from(wrap.v.to_unsafe, 32)
      flags = InterfaceFlags.new(wrap.iflags)
      case wrap.type
      when K::PF_ADDR_DYNIFTL
        new(Kind::Interface, name: PF.read_name(v.to_unsafe, LibPF::IFNAMSIZ), interface_flags: flags)
      when K::PF_ADDR_TABLE
        new(Kind::Table, name: PF.read_name(v.to_unsafe, LibPF::PF_TABLE_NAME_SIZE))
      when K::PF_ADDR_NOROUTE    then new(Kind::NoRoute)
      when K::PF_ADDR_URPFFAILED then new(Kind::UrpfFailed)
      when K::PF_ADDR_RANGE      then new(Kind::Range, family, v[0, 16], v[16, 16])
      else
        zero = v.all?(&.zero?)
        new(Kind::Network, zero ? Family::Unspec : family, v[0, 16], v[16, 16])
      end
    end

    def ==(other : Address) : Bool
      return false unless @kind == other.kind && @negated == other.negated?
      case @kind
      when .interface?
        @name == other.name && @interface_flags == other.interface_flags
      when .table?
        @name == other.name
      when .network?, .range?
        @bytes == other.bytes && @mask == other.mask
      else
        true
      end
    end

    def hash(hasher)
      hasher = @kind.hash(hasher)
      hasher = @negated.hash(hasher)
      hasher = @name.hash(hasher)
      @bytes.hash(hasher)
    end
  end

  # A port condition of a rule (`port 22`, `port > 1023`,
  # `port 6000:6010`, `port 1 >< 1024`, `port != ssh`).
  struct Port
    enum Op : UInt8
      None       = 0
      Inside     = 1 # a >< b
      Equal      = 2
      NotEqual   = 3
      Less       = 4
      LessEqual  = 5
      Greater    = 6
      GreatEqual = 7
      Outside    = 8 # a <> b
      Range      = 9 # a:b
    end

    getter op : Op
    getter low : UInt16
    getter high : UInt16

    def initialize(@op : Op, @low : UInt16 = 0_u16, @high : UInt16 = 0_u16)
    end

    NONE = new(Op::None)

    # Parses a port as pf.conf writes it: a number, a service name
    # (`"ssh"`, looked up in /etc/services for `proto`), `"6000:6010"`,
    # `"> 1023"`, `"!= 80"`, `"1 >< 1024"`, `"1 <> 1024"`, or a Crystal
    # range (`6000..6010`).
    def self.parse(value : Port, proto : String = "tcp") : Port
      value
    end

    # Any other value is parsed from its text form.
    def self.parse(value, proto : String = "tcp") : Port
      parse(value.to_s, proto)
    end

    def self.parse(value : Int, proto : String = "tcp") : Port
      new(Op::Equal, number(value), 0_u16)
    end

    def self.parse(value : Range, proto : String = "tcp") : Port
      low = value.begin || raise ArgumentError.new("port range needs a start")
      high = value.end || raise ArgumentError.new("port range needs an end")
      high -= 1 if value.excludes_end?
      new(Op::Range, number(low), number(high))
    end

    def self.parse(value : Symbol, proto : String = "tcp") : Port
      parse(value.to_s, proto)
    end

    def self.parse(text : String, proto : String = "tcp") : Port
      spec = text.strip
      if match = spec.match(/\A(\S+)\s*(><|<>)\s*(\S+)\z/)
        op = match[2] == "><" ? Op::Inside : Op::Outside
        return new(op, service(match[1], proto), service(match[3], proto))
      end
      if match = spec.match(/\A(!=|<=|>=|<|>|=)\s*(\S+)\z/)
        op = case match[1]
             when "!=" then Op::NotEqual
             when "<=" then Op::LessEqual
             when ">=" then Op::GreatEqual
             when "<"  then Op::Less
             when ">"  then Op::Greater
             else           Op::Equal
             end
        return new(op, service(match[2], proto), 0_u16)
      end
      if match = spec.match(/\A([^:\s]+):([^:\s]+)\z/)
        low = service(match[1], proto)
        high = match[2] == "*" ? 65535_u16 : service(match[2], proto)
        return new(Op::Range, low, high)
      end
      new(Op::Equal, service(spec, proto), 0_u16)
    end

    private def self.number(value : Int) : UInt16
      raise ArgumentError.new("port #{value} out of range") unless 0 <= value <= 65535
      value.to_u16
    end

    # :nodoc:
    def self.service(text : String, proto : String) : UInt16
      if number = text.to_i?
        return number(number)
      end
      {% if flag?(:freebsd) %}
        PF.netdb_lock.synchronize do
          entry = LibPF.getservbyname(text, proto)
          entry = LibPF.getservbyname(text, nil) if entry.null?
          return Port.ntohs(entry.value.s_port.to_u16!) unless entry.null?
        end
      {% end %}
      raise ArgumentError.new("unknown port #{text.inspect}")
    end

    def none? : Bool
      @op.none?
    end

    # pfctl's form, e.g. `"port = ssh"`, `"port 6000:6010"`.
    def format(io : IO, proto : String = "tcp", numeric : Bool = false) : Nil # ameba:disable Metrics/CyclomaticComplexity
      return if @op.none?
      a = @low.to_s
      if !numeric && (@op.equal? || @op.not_equal?)
        a = Port.service_name(@low, proto) || a
      end
      b = @high.to_s
      io << "port"
      case @op
      when .inside?      then io << ' ' << a << " >< " << b
      when .outside?     then io << ' ' << a << " <> " << b
      when .equal?       then io << " = " << a
      when .not_equal?   then io << " != " << a
      when .less?        then io << " < " << a
      when .less_equal?  then io << " <= " << a
      when .greater?     then io << " > " << a
      when .great_equal? then io << " >= " << a
      when .range?       then io << ' ' << a << ':' << b
      end
    end

    def to_s(io : IO) : Nil
      format(io, "tcp")
    end

    # :nodoc:
    def self.service_name(port : UInt16, proto : String) : String?
      {% if flag?(:freebsd) %}
        network = Port.htons(port).to_i32
        PF.netdb_lock.synchronize do
          entry = LibPF.getservbyport(network, proto)
          entry.null? ? nil : String.new(entry.value.s_name)
        end
      {% else %}
        nil
      {% end %}
    end

    # :nodoc:
    # Host to network byte order. The kernel keeps ports in network order,
    # also in the numbers of its nvlists.
    def self.htons(port : UInt16) : UInt16
      IO::ByteFormat::SystemEndian == IO::ByteFormat::BigEndian ? port : port.byte_swap
    end

    # :nodoc:
    def self.ntohs(port : UInt16) : UInt16
      htons(port)
    end
  end
end
