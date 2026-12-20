module FreeBSD::Unbound
  # Reverse-lookup name of an address: `"4.3.2.1.in-addr.arpa"` for
  # `1.2.3.4`, nibbles under `ip6.arpa` for IPv6. No trailing dot.
  def self.reverse_name(ip : String) : String
    family, bytes = parse_ip(ip)
    if family == :inet
      "#{bytes.to_a.reverse.join('.')}.in-addr.arpa"
    else
      "#{nibbles(bytes).reverse.join('.')}.ip6.arpa"
    end
  end

  # The reverse zone for a network in CIDR notation: `10.0.0.0/24` gives
  # `0.0.10.in-addr.arpa`, `fd00:1::/32` the matching `ip6.arpa` zone.
  #
  # The prefix must fall on an octet (IPv4) or nibble (IPv6) boundary;
  # classless (RFC 2317) delegations are not expressible as one zone and
  # raise `InvalidError`.
  def self.ptr_zone(cidr : String) : String
    host, slash, bits_text = cidr.partition('/')
    bits = slash == "/" ? bits_text.to_i? : nil
    raise InvalidError.new("not a CIDR network: #{cidr.inspect}") unless bits
    family, bytes = parse_ip(host)
    if family == :inet
      raise InvalidError.new("IPv4 prefix must be 0..32 and a multiple of 8: #{cidr}") unless bits.in?(0..32) && bits % 8 == 0
      labels = bytes.to_a[0, bits // 8].map(&.to_s)
      labels.empty? ? "in-addr.arpa" : "#{labels.reverse.join('.')}.in-addr.arpa"
    else
      raise InvalidError.new("IPv6 prefix must be 0..128 and a multiple of 4: #{cidr}") unless bits.in?(0..128) && bits % 4 == 0
      labels = nibbles(bytes)[0, bits // 4]
      labels.empty? ? "ip6.arpa" : "#{labels.reverse.join('.')}.ip6.arpa"
    end
  end

  # Parses a textual address strictly (inet_pton(3)); returns the family
  # (`:inet` or `:inet6`) and its network-order bytes.
  # :nodoc:
  def self.parse_ip(text : String) : {Symbol, Bytes}
    bytes = Bytes.new(16, 0_u8)
    if LibC.inet_pton(LibC::AF_INET, text, bytes) == 1
      {:inet, bytes[0, 4]}
    elsif LibC.inet_pton(LibC::AF_INET6, text, bytes) == 1
      {:inet6, bytes}
    else
      raise InvalidError.new("not an IP address: #{text.inspect}")
    end
  end

  private def self.nibbles(bytes : Bytes) : Array(String)
    bytes.flat_map { |byte| [(byte >> 4).to_s(16), (byte & 0xf).to_s(16)] }
  end
end
