module FreeBSD::Net
  # :nodoc:
  module ND
    RTM_NEWNEIGH = 28_u16
    RTM_DELNEIGH = 29_u16
    RTM_GETNEIGH = 30_u16
    NDMSG_SIZE   =     12

    NDA_DST       = 1
    NDA_LLADDR    = 2
    NDA_CACHEINFO = 3
    NDA_IFINDEX   = 8

    NTF_PROXY  = 0x08_u8
    NTF_STICKY = 0x40_u8
    NTF_ROUTER = 0x80_u8

    # ndmsg: family, pad1, pad2 (u16), ifindex (i32), state (u16), flags,
    # type.
    def self.header(family : Int, index : UInt32 = 0_u32, state : UInt16 = 0_u16, flags : UInt8 = 0_u8) : IO::Memory
      io = IO::Memory.new
      io.write_byte(family.to_u8)
      io.write_byte(0_u8)
      io.write_bytes(0_u16, IO::ByteFormat::SystemEndian)
      io.write_bytes(index.to_i32, IO::ByteFormat::SystemEndian)
      io.write_bytes(state, IO::ByteFormat::SystemEndian)
      io.write_byte(flags)
      io.write_byte(0_u8)
      io
    end
  end

  # An ARP (IPv4) or NDP (IPv6) table entry (`arp -an`, `ndp -an`).
  struct Neighbor
    # Neighbor reachability (`NUD_*`), as ndp(8) shows it.
    @[Flags]
    enum State : UInt16
      Incomplete = 0x01
      Reachable  = 0x02
      Stale      = 0x04
      Delay      = 0x08
      Probe      = 0x10
      Failed     = 0x20
      NoArp      = 0x40
      Permanent  = 0x80
    end

    # The IP address.
    getter address : String
    # The link-level address, nil while resolution is incomplete.
    getter mac : MACAddress?
    getter interface_index : UInt32
    getter interface : String?
    getter state : State
    # Seconds since the entry was confirmed and last updated, when known.
    getter confirmed : Time::Span?
    getter updated : Time::Span?
    @flags : UInt8

    def initialize(@address, @mac, @interface_index, @interface, @state, @flags, @confirmed = nil, @updated = nil)
    end

    # :nodoc:
    def self.from_message(payload : Bytes, names : Hash(UInt32, String)) : Neighbor?
      return if payload.size < ND::NDMSG_SIZE
      family = payload[0].to_i32
      return unless family == AF_INET || family == AF_INET6
      index = IO::ByteFormat::SystemEndian.decode(Int32, payload[4, 4]).to_u32!
      state = State.new(IO::ByteFormat::SystemEndian.decode(UInt16, payload[8, 2]))
      attrs = FreeBSD::Netlink.parse_attrs(payload[ND::NDMSG_SIZE..])
      dst = FreeBSD::Netlink.find(attrs, ND::NDA_DST).try(&.data) || return
      return unless dst.size == (family == AF_INET6 ? 16 : 4)
      address = IPAddress.new(family, dst.dup, dst.size * 8).ip
      index = FreeBSD::Netlink.find(attrs, ND::NDA_IFINDEX).try(&.u32) || index
      mac = FreeBSD::Netlink.find(attrs, ND::NDA_LLADDR).try { |attr| MACAddress.new(attr.data.dup) if attr.data.size == 6 }
      confirmed = updated = nil
      if info = FreeBSD::Netlink.find(attrs, ND::NDA_CACHEINFO)
        if info.data.size >= 12
          confirmed = IO::ByteFormat::SystemEndian.decode(UInt32, info.data[0, 4]).to_i.seconds
          updated = IO::ByteFormat::SystemEndian.decode(UInt32, info.data[8, 4]).to_i.seconds
        end
      end
      new(address, mac, index, names[index]?, state, payload[10], confirmed, updated)
    end

    def inet6? : Bool
      address.includes?(':')
    end

    # A static entry (`arp -s`, `ndp -s`): it never expires.
    def permanent? : Bool
      state.permanent? || @flags & ND::NTF_STICKY != 0
    end

    # A published (proxy) entry (`arp -s ... pub`).
    def proxy? : Bool
      @flags & ND::NTF_PROXY != 0
    end

    # The neighbor said it is a router (IPv6).
    def router? : Bool
      @flags & ND::NTF_ROUTER != 0
    end

    # `"192.0.2.1 at 58:9c:fc:00:00:01 on em0 permanent"`.
    def to_s(io : IO) : Nil
      io << address << " at " << (mac || "(incomplete)")
      io << " on " << (interface || "if#{interface_index}")
      io << " permanent" if permanent?
      io << " published" if proxy?
      io << " router" if router?
    end

    def inspect(io : IO) : Nil
      io << "#<FreeBSD::Net::Neighbor " << self << '>'
    end
  end

  # The ARP and NDP tables (`arp -an`, `ndp -an`), or those of one
  # interface or family (`:inet`, `:inet6`).
  #
  # ```
  # FreeBSD::Net.neighbors(family: :inet, interface: "em0")
  # # => [#<FreeBSD::Net::Neighbor 192.0.2.1 at 58:9c:fc:00:00:01 on em0>]
  # ```
  def self.neighbors(*, family : Symbol? = nil, interface : String | Interface? = nil) : Array(Neighbor)
    {% unless flag?(:freebsd) %}
      raise UnsupportedPlatformError.new
    {% end %}
    names = interface_names
    index = interface.try { |name| Net.interface(name.to_s).index } || 0_u32
    families = family ? [family_number(family)] : [AF_INET, AF_INET6]
    list = [] of Neighbor
    families.each do |address_family|
      payload = ND.header(address_family, index)
      RT.call("RTM_GETNEIGH", ND::RTM_GETNEIGH, FreeBSD::Netlink::NLM_F_DUMP, payload.to_slice, interface.try(&.to_s)) do |type, body|
        next unless type == ND::RTM_NEWNEIGH
        Neighbor.from_message(body, names).try { |entry| list << entry }
      end
    end
    list
  end

  # The entry for `address` (on `interface`, which the kernel needs for a
  # lookup), or nil (`arp 192.0.2.1`).
  def self.neighbor?(address : String, interface : String | Interface) : Neighbor?
    neighbors(family: address.includes?(':') ? :inet6 : :inet, interface: interface).find { |entry| entry.address == address }
  end

  # Adds a static entry (`arp -s 192.0.2.9 02:00:00:00:00:09`, `ndp -s`).
  # With `permanent: false` it ages out like a learned one; `proxy: true`
  # answers for the address (`pub`). `replace: true` overwrites an
  # existing entry.
  def self.add_neighbor(address : String, mac : String | MACAddress, interface : String | Interface, *,
                        permanent : Bool = true, proxy : Bool = false, replace : Bool = false) : Neighbor
    ip = IPAddress.parse(address)
    lladdr = mac.is_a?(MACAddress) ? mac : MACAddress.parse(mac)
    iface = interface.is_a?(Interface) ? interface : Net.interface(interface)
    flags = 0_u8
    flags |= ND::NTF_STICKY if permanent
    flags |= ND::NTF_PROXY if proxy
    payload = ND.header(ip.family, iface.index, permanent ? Neighbor::State::Permanent.value : Neighbor::State::Reachable.value, flags)
    FreeBSD::Netlink.attr(payload, ND::NDA_DST, ip.bytes)
    FreeBSD::Netlink.attr(payload, ND::NDA_LLADDR, lladdr.bytes)
    mode = replace ? FreeBSD::Netlink::NLM_F_REPLACE : FreeBSD::Netlink::NLM_F_EXCL
    RT.call("RTM_NEWNEIGH", ND::RTM_NEWNEIGH, FreeBSD::Netlink::NLM_F_ACK | FreeBSD::Netlink::NLM_F_CREATE | mode,
      payload.to_slice, "#{ip.ip} on #{iface.name}")
    neighbor?(ip.ip, iface) ||
      raise NotFoundError.new("RTM_GETNEIGH", "#{ip.ip} on #{iface.name} was added but cannot be read back")
  end

  # Deletes the entry for `address` on `interface` (`arp -d`, `ndp -d`).
  # Raises `NotFoundError` when there is none.
  def self.delete_neighbor(address : String, interface : String | Interface) : Nil
    ip = IPAddress.parse(address)
    iface = interface.is_a?(Interface) ? interface : Net.interface(interface)
    payload = ND.header(ip.family, iface.index)
    FreeBSD::Netlink.attr(payload, ND::NDA_DST, ip.bytes)
    RT.call("RTM_DELNEIGH", ND::RTM_DELNEIGH, FreeBSD::Netlink::NLM_F_ACK, payload.to_slice, "#{ip.ip} on #{iface.name}")
  end
end
