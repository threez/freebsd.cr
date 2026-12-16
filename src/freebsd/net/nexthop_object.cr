module FreeBSD::Net
  # :nodoc:
  module NH
    RTM_NEWNEXTHOP = 104_u16
    RTM_DELNEXTHOP = 105_u16
    RTM_GETNEXTHOP = 106_u16
    NHMSG_SIZE     =       8

    NHA_ID        =  1
    NHA_GROUP     =  2
    NHA_BLACKHOLE =  4
    NHA_OIF       =  5
    NHA_GATEWAY   =  6
    NHA_FREEBSD   = 14
    NHAF_KNHOPS   =  1
    NHAF_TABLE    =  3
    NHAF_FAMILY   =  4
    NHAF_KID      =  5
    NHAF_AIF      =  6
    RTA_NH_ID     = 30

    # nhmsg: family, scope, protocol, reserved, flags (u32).
    def self.header(family : Int = 0, protocol : UInt8 = 0_u8) : IO::Memory
      io = IO::Memory.new
      io.write_byte(family.to_u8)
      io.write_byte(0_u8)
      io.write_byte(protocol)
      io.write_byte(0_u8)
      io.write_bytes(0_u32, IO::ByteFormat::SystemEndian)
      io
    end
  end

  # A nexthop object (`RTM_NEWNEXTHOP`): a gateway and interface, a
  # blackhole, or a weighted group of other nexthops, that routes refer to
  # by id (`Net.add_route(dst, nexthop: id)`). Changing which nexthop a
  # set of routes uses is then one operation.
  #
  # The kernel's own nexthops (`Net.nexthops(kernel: true)`) have no id
  # but a `kernel_id`, family and FIB.
  struct NexthopObject
    # The userland id, 0 for a kernel nexthop.
    getter id : UInt32
    getter family : Int32
    getter gateway : String?
    getter interface_index : UInt32
    getter interface : String?
    getter? blackhole : Bool
    # The members of a group: nexthop id and weight.
    getter group : Array({UInt32, UInt8})
    # Who installed it (`RTPROT_*`).
    getter protocol : UInt8
    # Kernel nexthops: the kernel's index and FIB.
    getter kernel_id : UInt32?
    getter fib : UInt32?

    def initialize(@id, @family, @gateway, @interface_index, @interface, @blackhole, @group, @protocol,
                   @kernel_id = nil, @fib = nil)
    end

    # :nodoc:
    def self.from_message(payload : Bytes, names : Hash(UInt32, String)) : NexthopObject
      attrs = FreeBSD::Netlink.parse_attrs(payload[NH::NHMSG_SIZE..])
      id = FreeBSD::Netlink.find(attrs, NH::NHA_ID).try(&.u32) || 0_u32
      index = FreeBSD::Netlink.find(attrs, NH::NHA_OIF).try(&.u32) || 0_u32
      group = [] of {UInt32, UInt8}
      if data = FreeBSD::Netlink.find(attrs, NH::NHA_GROUP).try(&.data)
        (data.size // 8).times do |i|
          group << {IO::ByteFormat::SystemEndian.decode(UInt32, data[i * 8, 4]), data[i * 8 + 4]}
        end
      end
      kernel_id = fib = nil
      if fbsd = FreeBSD::Netlink.find(attrs, NH::NHA_FREEBSD)
        nested = fbsd.nested
        kernel_id = FreeBSD::Netlink.find(nested, NH::NHAF_KID).try(&.u32)
        fib = FreeBSD::Netlink.find(nested, NH::NHAF_TABLE).try(&.u32)
      end
      new(id, payload[0].to_i32, Net.gateway_text(FreeBSD::Netlink.find(attrs, NH::NHA_GATEWAY), nil), index,
        names[index]?, !FreeBSD::Netlink.find(attrs, NH::NHA_BLACKHOLE).nil?, group, payload[2], kernel_id, fib)
    end

    def group? : Bool
      !group.empty?
    end

    # `"id 10 via 192.0.2.1 dev em0"`, `"id 20 group 10/1,11/3"`.
    def to_s(io : IO) : Nil
      io << "id " << id unless id.zero?
      kernel_id.try { |kid| io << "kernel id " << kid }
      if blackhole?
        io << " blackhole"
      elsif group?
        io << " group " << group.join(',') { |(member, weight)| "#{member}/#{weight}" }
      else
        gateway.try { |address| io << " via " << address }
        io << " dev " << (interface || "if#{interface_index}") unless interface_index.zero?
      end
      fib.try { |table| io << " fib " << table }
    end

    def inspect(io : IO) : Nil
      io << "#<FreeBSD::Net::NexthopObject " << self << '>'
    end
  end

  # The nexthop objects added from userland (`RTM_GETNEXTHOP`). With
  # `kernel: true`, the kernel's own nexthops of `fib` instead (the ones
  # routes use internally), optionally of one `family`.
  def self.nexthops(*, kernel : Bool = false, fib : Int = 0, family : Symbol? = nil) : Array(NexthopObject)
    {% unless flag?(:freebsd) %}
      raise UnsupportedPlatformError.new
    {% end %}
    # The kernel walks one family's table per dump (none without a family).
    if kernel && family.nil?
      return nexthops(kernel: true, fib: fib, family: :inet) + nexthops(kernel: true, fib: fib, family: :inet6)
    end
    payload = NH.header
    if kernel
      FreeBSD::Netlink.nested(payload, NH::NHA_FREEBSD) do |nested|
        FreeBSD::Netlink.attr(nested, NH::NHAF_KNHOPS, Bytes.empty)
        FreeBSD::Netlink.attr_u32(nested, NH::NHAF_TABLE, fib.to_u32)
        FreeBSD::Netlink.attr_u8(nested, NH::NHAF_FAMILY, family_number(family).to_u8) if family
      end
    end
    names = interface_names
    list = [] of NexthopObject
    begin
      RT.call("RTM_GETNEXTHOP", NH::RTM_GETNEXTHOP, FreeBSD::Netlink::NLM_F_DUMP, payload.to_slice) do |type, body|
        list << NexthopObject.from_message(body, names) if type == NH::RTM_NEWNEXTHOP && body.size >= NH::NHMSG_SIZE
      end
    rescue NotFoundError
      # ESRCH: no nexthop was ever added in this vnet
    end
    list
  end

  # The nexthop object `id`, or nil.
  def self.nexthop?(id : Int) : NexthopObject?
    payload = NH.header
    FreeBSD::Netlink.attr_u32(payload, NH::NHA_ID, id.to_u32)
    found = nil
    RT.call("RTM_GETNEXTHOP", NH::RTM_GETNEXTHOP, 0, payload.to_slice, "nexthop #{id}") do |type, body|
      found = NexthopObject.from_message(body, interface_names) if type == NH::RTM_NEWNEXTHOP && body.size >= NH::NHMSG_SIZE
    end
    found
  rescue NotFoundError
    nil
  end

  # Adds a nexthop object: `gateway` out of `interface` (both needed), or a
  # blackhole. `id` 0 picks the next free id. Returns it as installed.
  #
  # FreeBSD 15.1 cannot create blackhole nexthop objects: its `newnhop()`
  # hands `NHF_BLACKHOLE` to `nhop_set_blackhole()`, which expects
  # `RTF_BLACKHOLE`, so the nexthop gets no family. `blackhole: true` then
  # raises `InvalidError` (`EAFNOSUPPORT`); blackhole routes
  # (`add_route(..., blackhole: true)`) work.
  #
  # ```
  # hop = FreeBSD::Net.add_nexthop("192.0.2.1", interface: "em0", id: 10)
  # FreeBSD::Net.add_route("198.51.100.0/24", nexthop: hop.id)
  # ```
  def self.add_nexthop(gateway : String? = nil, *, interface : String | Interface? = nil, id : Int = 0,
                       blackhole : Bool = false) : NexthopObject
    payload =
      if blackhole
        NH.header(AF_INET).tap { |io| FreeBSD::Netlink.attr(io, NH::NHA_BLACKHOLE, Bytes.empty) }
      else
        gw = IPAddress.parse(gateway || raise InvalidError.new("nexthop", "a nexthop needs a gateway (or blackhole: true)"))
        name = interface || raise InvalidError.new("nexthop", "a nexthop needs an interface")
        NH.header(gw.family).tap do |io|
          FreeBSD::Netlink.attr(io, NH::NHA_GATEWAY, gw.bytes)
          FreeBSD::Netlink.attr_u32(io, NH::NHA_OIF, Net.interface(name.to_s).index)
        end
      end
    begin
      create_nexthop(payload, id)
    rescue ex : InvalidError
      raise ex unless blackhole && ex.errno == Errno::EAFNOSUPPORT
      raise InvalidError.new("RTM_NEWNEXTHOP", "this kernel cannot create blackhole nexthop objects " \
                                               "(FreeBSD 15.1 newnhop passes NHF_BLACKHOLE to nhop_set_blackhole)", Errno::EAFNOSUPPORT)
    end
  end

  # Adds a nexthop group (multipath): member nexthop ids with weights
  # (1..255).
  #
  # ```
  # FreeBSD::Net.add_nexthop_group({10 => 1, 11 => 3}, id: 20)
  # ```
  def self.add_nexthop_group(members : Hash(Int32, Int32) | Hash(UInt32, Int32), *, id : Int = 0) : NexthopObject
    raise InvalidError.new("nexthop", "a nexthop group needs members") if members.empty?
    data = IO::Memory.new
    members.each do |member, weight|
      raise InvalidError.new("nexthop", "weight must be 1..255, not #{weight}") unless 1 <= weight <= 255
      data.write_bytes(member.to_u32, IO::ByteFormat::SystemEndian)
      data.write_byte(weight.to_u8)
      data.write_byte(0_u8)
      data.write_bytes(0_u16, IO::ByteFormat::SystemEndian)
    end
    payload = NH.header
    FreeBSD::Netlink.attr(payload, NH::NHA_GROUP, data.to_slice)
    create_nexthop(payload, id)
  end

  # Deletes nexthop object `id`. Raises `NotFoundError` when there is none.
  def self.delete_nexthop(id : Int) : Nil
    payload = NH.header
    FreeBSD::Netlink.attr_u32(payload, NH::NHA_ID, id.to_u32)
    RT.call("RTM_DELNEXTHOP", NH::RTM_DELNEXTHOP, FreeBSD::Netlink::NLM_F_ACK, payload.to_slice, "nexthop #{id}")
  end

  private def self.create_nexthop(payload : IO::Memory, id : Int) : NexthopObject
    # The kernel reports an id it picks only to listeners, so pick it here.
    id = (nexthops.max_of?(&.id) || 0_u32) + 1 if id.zero?
    FreeBSD::Netlink.attr_u32(payload, NH::NHA_ID, id.to_u32)
    RT.call("RTM_NEWNEXTHOP", NH::RTM_NEWNEXTHOP,
      FreeBSD::Netlink::NLM_F_ACK | FreeBSD::Netlink::NLM_F_CREATE | FreeBSD::Netlink::NLM_F_EXCL,
      payload.to_slice, "nexthop #{id}")
    nexthop?(id) || raise NotFoundError.new("RTM_GETNEXTHOP", "nexthop #{id} was added but cannot be read back")
  end
end
