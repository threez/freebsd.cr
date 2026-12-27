module FreeBSD::Sysctl
  # A decoded value: integers as `Int64` (signed kinds) or `UInt64`
  # (unsigned kinds), integer arrays (`kern.cp_time`), strings, and the raw
  # bytes of opaque OIDs (structs, tables).
  alias Value = Int64 | UInt64 | ::String | Bytes | Array(Int64) | Array(UInt64)

  # `struct clockinfo` (`kern.clockrate`).
  record ClockInfo, hz : Int32, tick : Int32, stathz : Int32, profhz : Int32

  private CTL_MAXNAME = 24

  # The numeric MIB of `name` (sysctlnametomib(3)).
  def self.mib(name : ::String) : Array(Int32)
    {% if flag?(:freebsd) %}
      raise InvalidError.new("name2oid", "empty sysctl name") if name.empty?
      # The kernel would look up only the part before it.
      raise InvalidError.new("name2oid", "sysctl name #{name.inspect} contains a NUL byte") if name.byte_index(0_u8)
      buffer = Array(Int32).new(CTL_MAXNAME, 0)
      size = LibC::SizeT.new(CTL_MAXNAME * sizeof(Int32))
      query = StaticArray[0, 3]
      if LibC.sysctl(query.to_unsafe, 2, buffer.to_unsafe.as(Void*), pointerof(size), name.to_unsafe.as(Void*), name.bytesize) != 0
        errno = Errno.value
        raise NotFoundError.new("name2oid", "sysctl: unknown oid '#{name}'", errno) if errno.enoent?
        raise Error.from_errno("name2oid", name, errno)
      end
      buffer[0, size // sizeof(Int32)]
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # The OID `name` with its kind, format and flags. Raises `NotFoundError`.
  def self.oid(name : ::String) : OID
    mib = mib(name)
    oid_at(mib, name)
  end

  def self.oid?(name : ::String) : OID?
    oid(name)
  rescue NotFoundError
    nil
  end

  def self.exists?(name : ::String) : Bool
    !oid?(name).nil?
  end

  # The OID with this numeric MIB.
  def self.oid(mib : Array(Int32)) : OID
    oid_at(mib, query_string({0, 1}, mib) || raise NotFoundError.new("name", "sysctl: unknown oid #{mib.join('.')}"))
  end

  # The value of `name`, decoded by the OID's kind (see `Value`). Raises
  # `NotFoundError` for an unknown name and `InvalidError` for a node.
  def self.get(name : ::String) : Value
    oid(name).value
  end

  # The value, or nil when there is no such OID.
  def self.get?(name : ::String) : Value?
    get(name)
  rescue NotFoundError
    nil
  end

  # An integer OID as `Int64` (raises `InvalidError` for other kinds).
  def self.get_i64(name : ::String) : Int64
    case value = get(name)
    when Int64  then value
    when UInt64 then value <= Int64::MAX ? value.to_i64 : raise InvalidError.new("sysctl", "sysctl #{name}: #{value} does not fit Int64")
    else             raise InvalidError.new("sysctl", "sysctl #{name} is not an integer")
    end
  end

  def self.get_i64?(name : ::String) : Int64?
    get_i64(name)
  rescue NotFoundError
    nil
  end

  # An integer OID as `UInt64` (raises `InvalidError` for negative values
  # and other kinds).
  def self.get_u64(name : ::String) : UInt64
    case value = get(name)
    when UInt64 then value
    when Int64  then value >= 0 ? value.to_u64 : raise InvalidError.new("sysctl", "sysctl #{name}: #{value} is negative")
    else             raise InvalidError.new("sysctl", "sysctl #{name} is not an integer")
    end
  end

  def self.get_u64?(name : ::String) : UInt64?
    get_u64(name)
  rescue NotFoundError
    nil
  end

  # A string OID (raises `InvalidError` for other kinds).
  def self.get_string(name : ::String) : ::String
    get(name).as?(::String) || raise InvalidError.new("sysctl", "sysctl #{name} is not a string")
  end

  def self.get_string?(name : ::String) : ::String?
    get_string(name)
  rescue NotFoundError
    nil
  end

  # The raw bytes of any OID, as the kernel returns them.
  def self.get_bytes(name : ::String) : Bytes
    read(mib(name), name)
  end

  def self.get_bytes?(name : ::String) : Bytes?
    get_bytes(name)
  rescue NotFoundError
    nil
  end

  # Writes `value` to `name` (root). Integers must fit the OID's kind
  # (`true`/`false` count as 1/0), strings go to string OIDs, `Bytes` are
  # written as they are. Raises `InvalidError` for a node, a read-only OID,
  # a boot-time tunable (set it in loader.conf) or a value of the wrong
  # kind; `PermissionError` without the privilege.
  def self.set(name : ::String, value : Int | Bool | ::String | Bytes) : Nil
    oid = oid(name)
    raise InvalidError.new("sysctl", "sysctl #{name} is a node, not a value") if oid.node?
    unless oid.writable?
      reason = oid.boot_only? ? "a boot-time tunable (set it in /boot/loader.conf)" : "read-only"
      raise InvalidError.new("sysctl", "sysctl #{name} is #{reason}")
    end
    write(oid.mib, name, encode(oid, value))
  end

  # Calls the block with every OID below `prefix` (every OID without one)
  # that has a value, in the kernel's order. As in sysctl(8), OIDs marked
  # `CTLFLAG_SKIP` are shown below a named prefix (`sysctl kern.ipc`) but
  # left out of the whole tree (`sysctl -a`); `skip:` overrides that.
  # Nodes are not yielded (see `children`).
  def self.each(prefix : ::String? = nil, *, skip : Bool? = nil, & : OID ->) : Nil
    start = prefix ? mib(prefix) : [] of Int32
    if prefix && !(root = oid_at(start, prefix)).node?
      yield root
      return
    end
    # The first OID below a node is the "next" after it; with an empty MIB
    # the kernel starts at the top.
    current = start
    while (current = next_mib(current, skip.nil? ? prefix.nil? : skip)) && current[0, start.size] == start
      oid = query_string({0, 1}, current).try { |name| oid_at?(current, name) }
      yield oid if oid && !oid.node?
    end
  end

  # The OIDs of `each` as an array.
  def self.list(prefix : ::String? = nil, *, skip : Bool? = nil) : Array(OID)
    oids = [] of OID
    each(prefix, skip: skip) { |oid| oids << oid }
    oids
  end

  # The names directly below `name` (`"kern.ipc"` → `"kern.ipc.maxsockbuf"`,
  # …, and nodes like `"kern.ipc.tls"`).
  def self.children(name : ::String, *, skip : Bool? = nil) : Array(::String)
    depth = mib(name).size + 1
    names = [] of ::String
    each(name, skip: skip) do |oid|
      next if oid.mib.size < depth
      child = oid.name.split('.')[0, depth].join('.')
      names << child unless names.last? == child
    end
    names.uniq
  end

  # A `struct timeval` OID (`kern.boottime`) as a time.
  def self.time(name : ::String) : Time
    bytes = struct_bytes(name, "timeval", 16)
    seconds = IO::ByteFormat::SystemEndian.decode(Int64, bytes[0, 8])
    microseconds = IO::ByteFormat::SystemEndian.decode(Int64, bytes[8, 8])
    Time.unix(seconds) + microseconds.microseconds
  end

  # The clock rates (`kern.clockrate`).
  def self.clockinfo : ClockInfo
    bytes = struct_bytes("kern.clockrate", "clockinfo", 20)
    ints = (0...5).map { |index| IO::ByteFormat::SystemEndian.decode(Int32, bytes[index * 4, 4]) }
    ClockInfo.new(hz: ints[0], tick: ints[1], stathz: ints[3], profhz: ints[4])
  end

  # The 1, 5 and 15 minute load averages (`vm.loadavg`), as uptime(1)
  # shows them.
  def self.loadavg : {Float64, Float64, Float64}
    bytes = struct_bytes("vm.loadavg", "loadavg", 24)
    scale = IO::ByteFormat::SystemEndian.decode(Int64, bytes[16, 8]).to_f
    averages = (0...3).map { |index| IO::ByteFormat::SystemEndian.decode(UInt32, bytes[index * 4, 4]) / scale }
    {averages[0], averages[1], averages[2]}
  end

  private def self.struct_bytes(name : ::String, struct_name : ::String, size : Int32) : Bytes
    oid = oid(name)
    unless oid.struct_name == struct_name
      raise InvalidError.new("sysctl", "sysctl #{name} is not a struct #{struct_name} (format #{oid.format.inspect})")
    end
    bytes = read(oid.mib, name)
    raise SystemError.new("sysctl", "sysctl #{name}: #{bytes.size} bytes, expected at least #{size}") if bytes.size < size
    bytes
  end

  # :nodoc:
  def self.decode(oid : OID, bytes : Bytes) : Value
    kind = oid.kind
    case kind
    when .node?   then raise InvalidError.new("sysctl", "sysctl #{oid.name} is a node, not a value")
    when .string? then ::String.new(bytes[0, bytes.index(0_u8) || bytes.size])
    when .opaque? then bytes
    else
      width = kind.width
      count = bytes.size // width
      if kind.signed?
        values = Array(Int64).new(count) { |index| signed(bytes[index * width, width]) }
        count == 1 ? values[0] : values
      else
        values = Array(UInt64).new(count) { |index| unsigned(bytes[index * width, width]) }
        count == 1 ? values[0] : values
      end
    end
  end

  private def self.signed(bytes : Bytes) : Int64
    case bytes.size
    when 1 then bytes[0].to_i8!.to_i64
    when 2 then IO::ByteFormat::SystemEndian.decode(Int16, bytes).to_i64
    when 4 then IO::ByteFormat::SystemEndian.decode(Int32, bytes).to_i64
    else        IO::ByteFormat::SystemEndian.decode(Int64, bytes)
    end
  end

  private def self.unsigned(bytes : Bytes) : UInt64
    case bytes.size
    when 1 then bytes[0].to_u64
    when 2 then IO::ByteFormat::SystemEndian.decode(UInt16, bytes).to_u64
    when 4 then IO::ByteFormat::SystemEndian.decode(UInt32, bytes).to_u64
    else        IO::ByteFormat::SystemEndian.decode(UInt64, bytes)
    end
  end

  private def self.encode(oid : OID, value : Int | Bool | ::String | Bytes) : Bytes
    return value if value.is_a?(Bytes)
    kind = oid.kind
    if value.is_a?(::String)
      if kind.string?
        # Terminated, like sysctl(8) does: the kernel copies exactly the
        # bytes it is given, and readers treat the value as a C string.
        raise InvalidError.new("sysctl", "sysctl #{oid.name}: the value contains a NUL byte") if value.includes?('\0')
        bytes = Bytes.new(value.bytesize + 1)
        bytes.copy_from(value.to_unsafe, value.bytesize)
        return bytes
      end
      raise InvalidError.new("sysctl", "sysctl #{oid.name} is #{kind_text(kind)}, not a string")
    end
    raise InvalidError.new("sysctl", "sysctl #{oid.name} is #{kind_text(kind)}, not an integer") unless kind.integer?
    number = value.is_a?(Bool) ? (value ? 1_i128 : 0_i128) : value.to_i128
    low, high = kind.range
    raise InvalidError.new("sysctl", "sysctl #{oid.name}: #{number} is out of range for #{kind} (#{low}..#{high})") unless low <= number <= high
    integer_bytes(kind.width, number)
  end

  # `number` (in range) as a native integer of `width` bytes; the low bits
  # are the same for signed and unsigned values.
  private def self.integer_bytes(width : Int32, number : Int128) : Bytes
    io = IO::Memory.new(width)
    case width
    when 1 then io.write_bytes(number.to_u8!, IO::ByteFormat::SystemEndian)
    when 2 then io.write_bytes(number.to_u16!, IO::ByteFormat::SystemEndian)
    when 4 then io.write_bytes(number.to_u32!, IO::ByteFormat::SystemEndian)
    else        io.write_bytes(number.to_u64!, IO::ByteFormat::SystemEndian)
    end
    io.to_slice
  end

  private def self.kind_text(kind : Kind) : ::String
    case kind
    when .string? then "a string"
    when .opaque? then "opaque (write Bytes)"
    else               "#{kind.to_s.downcase} (an integer)"
    end
  end

  private def self.oid_at(mib : Array(Int32), name : ::String) : OID
    oid_at?(mib, name) || raise NotFoundError.new("oidfmt", "sysctl: unknown oid '#{name}'")
  end

  private def self.oid_at?(mib : Array(Int32), name : ::String) : OID?
    bytes = query({0, 4}, mib) || return
    return if bytes.size < 4
    word = IO::ByteFormat::SystemEndian.decode(UInt32, bytes[0, 4])
    kind = Kind.from_value?(word & 0xf) || return
    format_bytes = bytes[4..]
    format = ::String.new(format_bytes[0, format_bytes.index(0_u8) || format_bytes.size])
    OID.new(name, mib, kind, format, Flags.new(word & ~0xf_u32 & 0xff0ff000_u32))
  end

  # The next OID's MIB after `mib`, or nil at the end.
  private def self.next_mib(mib : Array(Int32), skip : Bool) : Array(Int32)?
    bytes = query({0, skip ? 2 : 7}, mib) || return
    Array(Int32).new(bytes.size // 4) { |index| IO::ByteFormat::SystemEndian.decode(Int32, bytes[index * 4, 4]) }
  end

  # :nodoc:
  # A string from a `{0,x}` metadata node, or nil when there is none.
  def self.query_string(node : {Int32, Int32}, mib : Array(Int32)) : ::String?
    bytes = query(node, mib) || return
    text = ::String.new(bytes[0, bytes.index(0_u8) || bytes.size])
    text.empty? ? nil : text
  end

  # A `{0,x,mib…}` metadata query; nil on ENOENT.
  private def self.query(node : {Int32, Int32}, mib : Array(Int32)) : Bytes?
    {% if flag?(:freebsd) %}
      name = [node[0], node[1]] + mib
      size = LibC::SizeT.new(0)
      buffer = Bytes.new(1024)
      loop do
        size = LibC::SizeT.new(buffer.size)
        break if LibC.sysctl(name.to_unsafe, name.size, buffer.to_unsafe.as(Void*), pointerof(size), nil, 0) == 0
        errno = Errno.value
        return nil if errno.enoent?
        if errno.enomem? && buffer.size < 1 << 20
          buffer = Bytes.new(buffer.size * 4)
          next
        end
        raise Error.from_errno("sysctl", name.join('.'), errno)
      end
      buffer[0, size]
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # :nodoc:
  # The raw value at `mib`; the buffer grows with values that do.
  def self.read(mib : Array(Int32), name : ::String) : Bytes
    {% if flag?(:freebsd) %}
      size = LibC::SizeT.new(0)
      if LibC.sysctl(mib.to_unsafe, mib.size, nil, pointerof(size), nil, 0) != 0
        raise Error.from_errno("sysctl", name)
      end
      capacity = size + size // 8 + 64
      loop do
        buffer = Bytes.new(capacity)
        size = LibC::SizeT.new(capacity)
        return buffer[0, size] if LibC.sysctl(mib.to_unsafe, mib.size, buffer.to_unsafe.as(Void*), pointerof(size), nil, 0) == 0
        errno = Errno.value
        raise Error.from_errno("sysctl", name, errno) unless errno.enomem? && capacity < 1 << 29
        capacity *= 2
      end
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  private def self.write(mib : Array(Int32), name : ::String, bytes : Bytes) : Nil
    {% if flag?(:freebsd) %}
      if LibC.sysctl(mib.to_unsafe, mib.size, nil, nil, bytes.to_unsafe.as(Void*), bytes.size) != 0
        raise Error.from_errno("sysctl", name)
      end
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end
end
