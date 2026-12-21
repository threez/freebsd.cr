module FreeBSD::Net
  AF_INET  =  2
  AF_INET6 = 28

  # An interface address with its prefix length (`"192.0.2.1/24"`,
  # `"2001:db8::1/64"`); without a prefix it is a host (/32, /128).
  struct IPAddress
    getter family : Int32
    getter bytes : Bytes
    getter prefix : Int32

    # Raises `InvalidError` unless `bytes` is 4 bytes for `AF_INET` or 16
    # for `AF_INET6` and the prefix fits the address.
    def initialize(@family : Int32, @bytes : Bytes, @prefix : Int32)
      unless @family == AF_INET || @family == AF_INET6
        raise InvalidError.new("address", "unsupported address family #{@family}")
      end
      size = @family == AF_INET6 ? 16 : 4
      unless @bytes.size == size
        raise InvalidError.new("address", "an #{@family == AF_INET6 ? "IPv6" : "IPv4"} address has #{size} bytes, not #{@bytes.size}")
      end
      raise InvalidError.new("address", "prefix length #{@prefix} out of range 0..#{size * 8}") unless 0 <= @prefix <= size * 8
    end

    def self.parse(value : IPAddress) : IPAddress
      value
    end

    def self.parse(text : String) : IPAddress
      # inet_pton would stop at a NUL and accept the part before it.
      raise InvalidError.new("address", "invalid address #{text.inspect}") if text.includes?('\0')
      ip, slash, bits = text.strip.partition('/')
      family = ip.includes?(':') ? AF_INET6 : AF_INET
      size = family == AF_INET6 ? 16 : 4
      bytes = Bytes.new(size)
      {% if flag?(:freebsd) %}
        if LibNet.inet_pton(family, ip, bytes.to_unsafe) != 1
          raise InvalidError.new("address", "invalid address #{text.inspect}")
        end
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
      max = size * 8
      prefix = slash.empty? ? max : (bits.to_i? || -1)
      raise InvalidError.new("address", "bad prefix length in #{text.inspect}") unless 0 <= prefix <= max
      new(family, bytes, prefix)
    end

    def inet6? : Bool
      @family == AF_INET6
    end

    # The address without the prefix.
    def ip : String
      {% if flag?(:freebsd) %}
        buffer = Bytes.new(64)
        LibNet.inet_ntop(@family, @bytes.to_unsafe, buffer.to_unsafe.as(LibC::Char*), buffer.size)
        String.new(buffer.to_unsafe)
      {% else %}
        @bytes.join('.')
      {% end %}
    end

    # `"192.0.2.1/24"`.
    def to_s(io : IO) : Nil
      io << ip << '/' << @prefix
    end

    def inspect(io : IO) : Nil
      io << "#<FreeBSD::Net::IPAddress " << self << '>'
    end

    def ==(other : IPAddress) : Bool
      @family == other.family && @bytes == other.bytes && @prefix == other.prefix
    end

    def hash(hasher)
      hasher = @family.hash(hasher)
      hasher = @prefix.hash(hasher)
      @bytes.hash(hasher)
    end
  end

  # A MAC address (`"02:00:00:00:00:01"`).
  struct MACAddress
    getter bytes : Bytes

    def initialize(@bytes : Bytes)
    end

    def self.parse(text : String) : MACAddress
      parts = text.strip.split(':')
      unless parts.size == 6 && parts.all? { |part| part.size.in?(1, 2) && part.to_u8?(16) }
        raise InvalidError.new("mac", "invalid MAC address #{text.inspect}")
      end
      new(Bytes.new(6) { |index| parts[index].to_u8(16) })
    end

    def to_s(io : IO) : Nil
      @bytes.each_with_index do |byte, index|
        io << ':' if index > 0
        io << byte.to_s(16).rjust(2, '0')
      end
    end

    def ==(other : MACAddress) : Bool
      @bytes == other.bytes
    end
  end
end
