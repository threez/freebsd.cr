module FreeBSD::Net
  # Route flags (`RTF_*`), as netstat(1) `-r` shows them.
  @[Flags]
  enum RouteFlags : UInt32
    Up        =        0x1
    Gateway   =        0x2
    Host      =        0x4
    Reject    =        0x8
    Dynamic   =       0x10
    Modified  =       0x20
    Done      =       0x40
    Static    =      0x800
    Blackhole =     0x1000
    Proto2    =     0x4000
    Proto1    =     0x8000
    Proto3    =    0x40000
    FixedMtu  =    0x80000
    Pinned    =   0x100000
    Local     =   0x200000
    Broadcast =   0x400000
    Multicast =   0x800000
    Sticky    = 0x10000000
  end

  # :nodoc:
  module RT
    RTM_NEWROUTE = 24_u16
    RTM_DELROUTE = 25_u16
    RTM_GETROUTE = 26_u16

    RTA_DST       =  1
    RTA_OIF       =  4
    RTA_GATEWAY   =  5
    RTA_METRICS   =  8
    RTA_MULTIPATH =  9
    RTA_WEIGHT    = 13
    RTA_RTFLAGS   = 14
    RTA_TABLE     = 15
    RTA_VIA       = 18
    RTA_EXPIRES   = 23
    RTAX_MTU      =  2

    RTPROT_STATIC =      4_u8
    RTM_F_PREFIX  = 0x800_u32
    RTMSG_SIZE    =        12

    # rtmsg: family, dst_len, src_len, tos, table, protocol, scope, type,
    # flags.
    def self.route_header(family : Int, prefix : Int = 0, type : UInt8 = 0_u8,
                          protocol : UInt8 = 0_u8, flags : UInt32 = 0_u32) : IO::Memory
      io = IO::Memory.new
      io.write_byte(family.to_u8)
      io.write_byte(prefix.to_u8)
      io.write_byte(0_u8)
      io.write_byte(0_u8)
      io.write_byte(0_u8) # rtm_table: RTA_TABLE carries the FIB
      io.write_byte(protocol)
      io.write_byte(0_u8)
      io.write_byte(type)
      io.write_bytes(flags, IO::ByteFormat::SystemEndian)
      io
    end
  end

  # One path of a route: the gateway (or none for a directly connected
  # network), the interface and, for multipath routes, its weight.
  record Nexthop, gateway : String?, interface_index : UInt32, interface : String?, weight : UInt32? = nil do
    def to_s(io : IO) : Nil
      gateway.try { |address| io << "via " << address }
      if name = interface || (interface_index > 0 ? "if#{interface_index}" : nil)
        io << ' ' if gateway
        io << "dev " << name
      end
      weight.try { |value| io << " weight " << value }
    end
  end

  # A routing table entry (`route get`, `netstat -rn`).
  struct Route
    # What the route does with packets (`rtm_type`).
    enum Kind : UInt8
      # Forward to the gateway / interface.
      Unicast = 1
      # Drop silently (`route add -blackhole`).
      Blackhole = 6
      # Drop and report unreachable (the kernel reports reject routes as
      # `Prohibit`).
      Unreachable = 7
      # Drop and report unreachable (`route add -reject`).
      Prohibit = 8
    end

    # The destination network (`0.0.0.0/0` for the default route).
    getter destination : IPAddress
    # The gateway address, nil for a directly connected route.
    getter gateway : String?
    # The index of the outgoing interface.
    getter interface_index : UInt32
    # The name of the outgoing interface.
    getter interface : String?
    # The routing table (FIB) the route is in.
    getter fib : UInt32
    getter kind : Kind
    getter flags : RouteFlags
    # Who installed the route (`RTPROT_*`: 2 kernel, 4 static, …).
    getter protocol : UInt8
    # The path MTU, when set explicitly (`route add -mtu`).
    getter mtu : UInt32?
    # The path weight, when not the default.
    getter weight : UInt32?
    # Time until the route expires, if it does.
    getter expires : Time::Span?
    # The paths of a multipath route (empty otherwise).
    getter nexthops : Array(Nexthop)
    # The nexthop object the route uses (`Net.add_route(dst, nexthop:)`).
    getter nexthop_id : UInt32?

    def initialize(@destination, @gateway, @interface_index, @interface, @fib, @kind, @flags,
                   @protocol, @mtu = nil, @weight = nil, @expires = nil, @nexthops = [] of Nexthop,
                   @nexthop_id = nil)
    end

    # :nodoc:
    def self.from_message(payload : Bytes, names : Hash(UInt32, String)) : Route?
      return if payload.size < RT::RTMSG_SIZE
      attrs = FreeBSD::Netlink.parse_attrs(payload[RT::RTMSG_SIZE..])
      destination = destination(payload, attrs) || return
      nexthops = FreeBSD::Netlink.find(attrs, RT::RTA_MULTIPATH).try { |attr| Net.parse_multipath(attr.data, names) } || [] of Nexthop
      index = u32(attrs, RT::RTA_OIF) || nexthops.first?.try(&.interface_index) || 0_u32
      new(destination,
        Net.gateway_text(FreeBSD::Netlink.find(attrs, RT::RTA_GATEWAY), FreeBSD::Netlink.find(attrs, RT::RTA_VIA)),
        index, names[index]?, u32(attrs, RT::RTA_TABLE) || payload[4].to_u32,
        Kind.from_value?(payload[7]) || Kind::Unicast, RouteFlags.new(u32(attrs, RT::RTA_RTFLAGS) || 0_u32),
        payload[5], metric_mtu(attrs), u32(attrs, RT::RTA_WEIGHT),
        u32(attrs, RT::RTA_EXPIRES).try(&.to_i.seconds), nexthops, u32(attrs, NH::RTA_NH_ID))
    end

    # An IPv4 or IPv6 destination (other families are skipped).
    private def self.destination(payload : Bytes, attrs : Array(FreeBSD::Netlink::Attr)) : IPAddress?
      family = payload[0].to_i32
      return unless family == AF_INET || family == AF_INET6
      size = family == AF_INET6 ? 16 : 4
      dst = FreeBSD::Netlink.find(attrs, RT::RTA_DST).try(&.data.dup) || Bytes.new(size)
      IPAddress.new(family, dst, payload[1].to_i32) if dst.size == size
    end

    private def self.u32(attrs : Array(FreeBSD::Netlink::Attr), type : Int32) : UInt32?
      FreeBSD::Netlink.find(attrs, type).try(&.u32)
    end

    # RTA_METRICS / RTAX_MTU, when set.
    private def self.metric_mtu(attrs : Array(FreeBSD::Netlink::Attr)) : UInt32?
      metrics = FreeBSD::Netlink.find(attrs, RT::RTA_METRICS) || return
      mtu = FreeBSD::Netlink.find(metrics.nested, RT::RTAX_MTU).try(&.u32)
      mtu unless mtu == 0
    end

    def default? : Bool
      @destination.prefix == 0
    end

    def host? : Bool
      @flags.host? || @destination.prefix == @destination.bytes.size * 8
    end

    def inet6? : Bool
      @destination.inet6?
    end

    # Added by an administrator (`route add`), not by the kernel.
    def static? : Bool
      @flags.static?
    end

    def multipath? : Bool
      !@nexthops.empty?
    end

    def blackhole? : Bool
      @kind.blackhole?
    end

    def reject? : Bool
      @kind.prohibit? || @kind.unreachable?
    end

    # `"default via 192.0.2.1 dev em0"`, `"198.51.100.0/24 dev epair0a"`.
    def to_s(io : IO) : Nil
      io << (default? ? "default" : @destination.to_s)
      io << " blackhole" if blackhole?
      io << " reject" if reject?
      if multipath?
        @nexthops.each { |hop| io << " nexthop " << hop }
      else
        @gateway.try { |address| io << " via " << address }
        if name = @interface || (@interface_index > 0 ? "if#{@interface_index}" : nil)
          io << " dev " << name
        end
      end
      io << " fib " << @fib unless @fib.zero?
      @mtu.try { |value| io << " mtu " << value }
    end

    def inspect(io : IO) : Nil
      io << "#<FreeBSD::Net::Route " << self << '>'
    end
  end

  # :nodoc:
  def self.gateway_text(gateway : FreeBSD::Netlink::Attr?, via : FreeBSD::Netlink::Attr?) : String?
    if attr = gateway
      family = attr.data.size == 16 ? AF_INET6 : AF_INET
      return unless attr.data.size.in?(4, 16)
      return IPAddress.new(family, attr.data.dup, attr.data.size * 8).ip
    end
    if attr = via
      # struct rtvia: sa_family_t (one byte on FreeBSD), then the address.
      return if attr.data.size < 5
      family = attr.data[0].to_i32
      size = family == AF_INET6 ? 16 : 4
      return if attr.data.size < 1 + size
      IPAddress.new(family, attr.data[1, size].dup, size * 8).ip
    end
  end

  # :nodoc:
  # RTA_MULTIPATH: rtnexthop {len u16, flags u8, hops u8, ifindex i32},
  # then the hop's own attributes (its gateway).
  def self.parse_multipath(data : Bytes, names : Hash(UInt32, String)) : Array(Nexthop)
    hops = [] of Nexthop
    offset = 0
    while offset + 8 <= data.size
      length = IO::ByteFormat::SystemEndian.decode(UInt16, data[offset, 2]).to_i
      break if length < 8 || offset + length > data.size
      weight = data[offset + 3].to_u32
      index = IO::ByteFormat::SystemEndian.decode(UInt32, data[offset + 4, 4])
      attrs = FreeBSD::Netlink.parse_attrs(data[offset + 8, length - 8])
      gateway = gateway_text(FreeBSD::Netlink.find(attrs, RT::RTA_GATEWAY), FreeBSD::Netlink.find(attrs, RT::RTA_VIA))
      hops << Nexthop.new(gateway, index, names[index]?, weight)
      offset += FreeBSD::Netlink.align(length)
    end
    hops
  end

  # The number of routing tables (`net.fibs`); FIBs are numbered from 0.
  # Raise it with the `net.fibs` loader tunable (or sysctl, since 13.0).
  def self.fibs : Int32
    {% if flag?(:freebsd) %}
      begin
        Sysctl.get_i64("net.fibs").to_i32
      rescue ex : Sysctl::Error
        raise Error.from_errno("sysctl net.fibs", ex.errno || Errno::EINVAL)
      end
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # The routing table (`netstat -rn -F fib`): every route of `fib`, or of
  # every FIB with `fib: :all`. `family:` limits it to `:inet` or `:inet6`.
  # Includes the routes the kernel adds itself (interface networks, local
  # addresses, loopback).
  #
  # ```
  # FreeBSD::Net.routes.find(&.default?) # => #<FreeBSD::Net::Route default via 192.0.2.1 dev em0>
  # FreeBSD::Net.routes(fib: 1, family: :inet6)
  # ```
  def self.routes(fib : Int | Symbol = 0, family : Symbol? = nil) : Array(Route)
    {% unless flag?(:freebsd) %}
      raise UnsupportedPlatformError.new
    {% end %}
    tables = fib.is_a?(Symbol) ? (fib == :all ? (0...fibs).to_a : raise InvalidError.new("fib", "fib must be a number or :all, not #{fib.inspect}")) : [fib.to_i]
    af = family_number(family)
    names = interface_names
    list = [] of Route
    tables.each do |table|
      payload = RT.route_header(af)
      FreeBSD::Netlink.attr_u32(payload, RT::RTA_TABLE, table.to_u32)
      RT.call("RTM_GETROUTE", RT::RTM_GETROUTE, FreeBSD::Netlink::NLM_F_DUMP, payload.to_slice, "fib #{table}") do |type, body|
        next unless type == RT::RTM_NEWROUTE
        Route.from_message(body, names).try { |route| list << route }
      end
    end
    list
  end

  # The route that would carry packets to `address` (`route get`), from
  # the longest matching prefix in `fib`; nil when there is none.
  def self.route_to(address : String | IPAddress, fib : Int = 0) : Route?
    lookup(parse_destination(address), fib, exact: false)
  end

  # The route for exactly `destination` (`"10.0.0.0/8"`, `"default"`) in
  # `fib`, or nil.
  def self.route?(destination : String | IPAddress, fib : Int = 0, family : Symbol? = nil) : Route?
    lookup(parse_destination(destination, family_number(family)), fib, exact: true)
  end

  # The default route of `fib` (`route get default`), IPv4 unless
  # `family: :inet6`.
  def self.default_route(fib : Int = 0, family : Symbol = :inet) : Route?
    route?("default", fib, family)
  end

  # Adds a route (`route add`): to `destination` (`"10.0.0.0/8"`, a host
  # address, or `"default"`) via `gateway`, or out of `interface` for a
  # directly connected network (`-interface`), in `fib`. A link-local
  # gateway names its interface: `"fe80::1%epair0b"`.
  #
  # `kind:` makes a `:blackhole` or `:reject` route (sent to lo0 unless a
  # gateway or interface is given). `mtu:` and `weight:` set the path MTU
  # and multipath weight. `replace: true` replaces an existing route to
  # the destination (`route change`), `append: true` adds another path to
  # it (multipath). `nexthop:` uses a nexthop object instead of a gateway
  # (see `Net.add_nexthop`). Returns the route as the kernel installed it.
  #
  # ```
  # FreeBSD::Net.add_route("default", "192.0.2.1")
  # FreeBSD::Net.add_route("198.51.100.0/24", interface: "bridge0", fib: 1)
  # FreeBSD::Net.add_route("203.0.113.0/24", kind: :blackhole)
  # ```
  def self.add_route(destination : String | IPAddress, gateway : String? = nil, *,
                     interface : String | Interface? = nil, fib : Int = 0,
                     kind : Route::Kind | Symbol = :unicast, mtu : Int? = nil, weight : Int? = nil,
                     replace : Bool = false, append : Bool = false, nexthop : Int? = nil) : Route
    gw, gw_scope = split_scope(gateway)
    gw_address = gw.try { |text| IPAddress.parse(text) }
    dst = parse_destination(destination, gw_address.try(&.family) || 0)
    type = route_kind(kind)
    check_metric("weight", weight)
    check_metric("MTU", mtu)
    ifname = interface.try(&.to_s) || gw_scope || (gw_address || type.unicast? ? nil : "lo0")
    unless gw_address || ifname || nexthop
      raise InvalidError.new("route", "route to #{dst} needs a gateway, an interface or a nexthop")
    end
    index = ifname.try { |name| Net.interface(name).index }
    payload = new_route_payload(dst, gw_address, index, fib, type, mtu, weight)
    nexthop.try { |id| FreeBSD::Netlink.attr_u32(payload, NH::RTA_NH_ID, id.to_u32) }
    RT.call("RTM_NEWROUTE", RT::RTM_NEWROUTE, new_route_flags(replace, append), payload.to_slice, route_subject(dst, fib))
    lookup(dst, fib, exact: true) ||
      raise NotFoundError.new("RTM_GETROUTE", "route to #{dst} (fib #{fib}) was added but cannot be read back")
  end

  private def self.check_metric(name : String, value : Int?) : Nil
    raise InvalidError.new("route", "bad #{name} #{value}") if value && !(0 < value <= UInt32::MAX)
  end

  # RTM_NEWROUTE: the header, destination, FIB, gateway, interface, RTF_*
  # flags (as route(8) sets them) and metrics.
  private def self.new_route_payload(dst : IPAddress, gateway : IPAddress?, index : UInt32?, fib : Int,
                                     type : Route::Kind, mtu : Int?, weight : Int?) : IO::Memory
    payload = RT.route_header(dst.family, dst.prefix, type.value, RT::RTPROT_STATIC)
    FreeBSD::Netlink.attr(payload, RT::RTA_DST, dst.bytes)
    FreeBSD::Netlink.attr_u32(payload, RT::RTA_TABLE, fib.to_u32)
    gateway.try { |address| write_gateway(payload, dst, address) }
    index.try { |value| FreeBSD::Netlink.attr_u32(payload, RT::RTA_OIF, value) }
    flags = RouteFlags::Up | RouteFlags::Static
    flags |= RouteFlags::Gateway if gateway
    flags |= RouteFlags::Blackhole if type.blackhole?
    flags |= RouteFlags::Reject if type.prohibit? || type.unreachable?
    FreeBSD::Netlink.attr_u32(payload, RT::RTA_RTFLAGS, flags.value)
    if mtu
      FreeBSD::Netlink.nested(payload, RT::RTA_METRICS) { |metrics| FreeBSD::Netlink.attr_u32(metrics, RT::RTAX_MTU, mtu.to_u32) }
    end
    weight.try { |value| FreeBSD::Netlink.attr_u32(payload, RT::RTA_WEIGHT, value.to_u32) }
    payload
  end

  private def self.new_route_flags(replace : Bool, append : Bool) : Int32
    mode = if replace
             FreeBSD::Netlink::NLM_F_REPLACE
           elsif append
             FreeBSD::Netlink::NLM_F_APPEND
           else
             FreeBSD::Netlink::NLM_F_EXCL
           end
    FreeBSD::Netlink::NLM_F_ACK | FreeBSD::Netlink::NLM_F_CREATE | mode
  end

  # Deletes the route to `destination` in `fib` (`route delete`). With
  # `gateway:` or `interface:` only the matching path of a multipath route
  # goes. Raises `NotFoundError` when there is no such route.
  def self.delete_route(destination : String | IPAddress | Route, *, gateway : String? = nil,
                        interface : String | Interface? = nil, fib : Int? = nil) : Nil
    if destination.is_a?(Route)
      fib ||= destination.fib
      destination = destination.destination
    end
    table = fib || 0
    gw, gw_scope = split_scope(gateway)
    gw_address = gw.try { |text| IPAddress.parse(text) }
    dst = parse_destination(destination, gw_address.try(&.family) || 0)
    payload = RT.route_header(dst.family, dst.prefix)
    FreeBSD::Netlink.attr(payload, RT::RTA_DST, dst.bytes)
    FreeBSD::Netlink.attr_u32(payload, RT::RTA_TABLE, table.to_u32)
    gw_address.try { |address| write_gateway(payload, dst, address) }
    (interface.try(&.to_s) || gw_scope).try { |name| FreeBSD::Netlink.attr_u32(payload, RT::RTA_OIF, Net.interface(name).index) }
    RT.call("RTM_DELROUTE", RT::RTM_DELROUTE, FreeBSD::Netlink::NLM_F_ACK, payload.to_slice, route_subject(dst, table))
  end

  # Sets the default route of `fib` to `gateway`, replacing any other
  # (`route add default` / `route change default`).
  def self.set_default_route(gateway : String, fib : Int = 0, interface : String | Interface? = nil) : Route
    add_route("default", gateway, interface: interface, fib: fib, replace: true)
  end

  # Adds the routes declared in the block, all or nothing: if one fails,
  # those added before it are undone again (a replaced route is restored,
  # see `Routes#apply`). Returns the added routes.
  #
  # ```
  # FreeBSD::Net.add_routes(fib: 1) do
  #   default "192.0.2.1"
  #   route "10.0.0.0/8", via: "192.0.2.254"
  #   route "198.51.100.0/24", interface: "bridge0"
  #   blackhole "203.0.113.0/24"
  # end
  # ```
  def self.add_routes(fib : Int = 0, &) : Array(Route)
    routes = Routes.new(fib)
    with routes yield routes
    routes.apply
  end

  # The routes of `Net.add_routes` and of jail specs: each directive
  # records one route, added in order by `#apply`.
  class Routes
    # One declared route.
    record Entry, destination : String, gateway : String?, interface : String?, fib : Int32,
      kind : Route::Kind, mtu : Int32?, weight : Int32?, replace : Bool

    getter entries = [] of Entry

    def initialize(@fib : Int32 = 0)
    end

    # A route to `destination` via the gateway `via`, or out of
    # `interface` (`route add -net 10.0.0.0/8 192.0.2.254`).
    def route(destination : String, via : String? = nil, *, interface : String | Interface? = nil,
              fib : Int? = nil, mtu : Int? = nil, weight : Int? = nil, replace : Bool = false) : Nil
      raise InvalidError.new("route", "route to #{destination} needs via: or interface:") unless via || interface
      add(destination, via, interface, fib, Route::Kind::Unicast, mtu, weight, replace)
    end

    # The default route (`route add default 192.0.2.1`); IPv6 when the
    # gateway is (`default "fe80::1%epair0b"`). Replaces an existing one.
    def default(via : String, *, interface : String | Interface? = nil, fib : Int? = nil) : Nil
      add("default", via, interface, fib, Route::Kind::Unicast, nil, nil, true)
    end

    # A route that drops packets silently (`route add -blackhole`).
    def blackhole(destination : String, *, fib : Int? = nil) : Nil
      add(destination, nil, nil, fib, Route::Kind::Blackhole, nil, nil, false)
    end

    # A route that drops packets and reports them unreachable
    # (`route add -reject`).
    def reject(destination : String, *, fib : Int? = nil) : Nil
      add(destination, nil, nil, fib, Route::Kind::Prohibit, nil, nil, false)
    end

    def empty? : Bool
      @entries.empty?
    end

    private def add(destination, via, interface, fib, kind, mtu, weight, replace) : Nil
      # Check addresses now, before anything changes.
      gw, _ = Net.split_scope(via)
      gw.try { |text| IPAddress.parse(text) }
      Net.parse_destination(destination, gw.try { |text| IPAddress.parse(text).family } || 0)
      table = (fib || @fib).to_i
      raise InvalidError.new("route", "bad fib #{table}") if table < 0
      @entries << Entry.new(destination, via, interface.try(&.to_s), table, kind, mtu.try(&.to_i32), weight.try(&.to_i32), replace)
    end

    # Adds the routes; on failure undoes those added before and raises: a
    # new route is deleted, a route that replaced another one is put back
    # as it was (read before the replacement). Undo is best effort, errors
    # while undoing are swallowed so the original error is the one raised.
    def apply : Array(Route)
      added = [] of Route
      undo = [] of {Route, Route?}
      @entries.each do |entry|
        previous = entry.replace ? Net.previous_route(entry.destination, entry.gateway, entry.fib) : nil
        route = Net.add_route(entry.destination, entry.gateway, interface: entry.interface, fib: entry.fib,
          kind: entry.kind, mtu: entry.mtu, weight: entry.weight, replace: entry.replace)
        added << route
        undo << {route, previous}
      end
      added
    rescue ex
      undo.try &.reverse_each do |(route, previous)|
        previous ? Net.restore_route(previous) : Net.delete_route(route)
      rescue
        # best effort
      end
      raise ex
    end
  end

  # :nodoc:
  # The route `Net.add_route(replace: true)` to `destination` is about to
  # replace, or nil when there is none.
  def self.previous_route(destination : String, gateway : String?, fib : Int) : Route?
    gw, _ = split_scope(gateway)
    family = gw.try { |text| IPAddress.parse(text).family } || 0
    lookup(parse_destination(destination, family), fib, exact: true)
  rescue Error
    nil
  end

  # :nodoc:
  # Puts a route read earlier back (all paths of a multipath route).
  def self.restore_route(route : Route) : Nil
    if route.nexthop_id
      add_route(route.destination, fib: route.fib, kind: route.kind, replace: true, nexthop: route.nexthop_id)
    elsif route.nexthops.size > 1
      route.nexthops.each_with_index do |path, index|
        add_route(route.destination, path.gateway, interface: path.interface, fib: route.fib, kind: route.kind,
          weight: path.weight.try(&.to_i32), replace: index == 0, append: index > 0)
      end
    else
      add_route(route.destination, route.gateway, interface: route.interface, fib: route.fib, kind: route.kind,
        mtu: route.mtu.try(&.to_i32), weight: route.weight.try(&.to_i32), replace: true)
    end
  end

  # :nodoc:
  def self.split_scope(gateway : String?) : {String?, String?}
    return {nil, nil} unless gateway
    address, percent, scope = gateway.strip.partition('%')
    {address, percent.empty? ? nil : scope}
  end

  # :nodoc:
  # `"default"` is 0.0.0.0/0, or ::/0 when `family` is AF_INET6.
  def self.parse_destination(value : String | IPAddress, family : Int = 0) : IPAddress
    return value if value.is_a?(IPAddress)
    if value.strip == "default"
      return family == AF_INET6 ? IPAddress.new(AF_INET6, Bytes.new(16), 0) : IPAddress.new(AF_INET, Bytes.new(4), 0)
    end
    address = IPAddress.parse(value)
    # Clear the host bits, as route(8) does: 10.1.2.3/8 is 10.0.0.0/8.
    bytes = address.bytes.dup
    bytes.each_index do |index|
      bits = address.prefix - index * 8
      bytes[index] = bits >= 8 ? bytes[index] : (bits <= 0 ? 0_u8 : bytes[index] & (0xff_u8 << (8 - bits)))
    end
    IPAddress.new(address.family, bytes, address.prefix)
  end

  private def self.lookup(dst : IPAddress, fib : Int, exact : Bool) : Route?
    payload = RT.route_header(dst.family, dst.prefix, flags: exact ? RT::RTM_F_PREFIX : 0_u32)
    FreeBSD::Netlink.attr(payload, RT::RTA_DST, dst.bytes)
    FreeBSD::Netlink.attr_u32(payload, RT::RTA_TABLE, fib.to_u32)
    found = nil
    RT.call("RTM_GETROUTE", RT::RTM_GETROUTE, 0, payload.to_slice, route_subject(dst, fib)) do |type, body|
      found = Route.from_message(body, interface_names) if type == RT::RTM_NEWROUTE
    end
    route = found
    # Without RTM_F_PREFIX handling the kernel answers with the best match.
    return if route && exact && route.destination != dst
    route
  rescue NotFoundError
    nil
  end

  private def self.write_gateway(io : IO, dst : IPAddress, gateway : IPAddress) : Nil
    if gateway.family == dst.family
      FreeBSD::Netlink.attr(io, RT::RTA_GATEWAY, gateway.bytes)
    else
      # IPv4 over an IPv6 next hop: struct rtvia.
      via = Bytes.new(1 + gateway.bytes.size)
      via[0] = gateway.family.to_u8
      via[1, gateway.bytes.size].copy_from(gateway.bytes)
      FreeBSD::Netlink.attr(io, RT::RTA_VIA, via)
    end
  end

  private def self.route_kind(kind : Route::Kind | Symbol) : Route::Kind
    return kind if kind.is_a?(Route::Kind)
    case kind
    when :unicast     then Route::Kind::Unicast
    when :blackhole   then Route::Kind::Blackhole
    when :reject      then Route::Kind::Prohibit
    when :unreachable then Route::Kind::Unreachable
    else                   raise InvalidError.new("route", "unknown route kind #{kind.inspect} (:unicast, :blackhole, :reject)")
    end
  end

  private def self.family_number(family : Symbol?) : Int32
    case family
    when nil    then 0
    when :inet  then AF_INET
    when :inet6 then AF_INET6
    else             raise InvalidError.new("family", "unknown family #{family.inspect} (:inet, :inet6)")
    end
  end

  private def self.route_subject(dst : IPAddress, fib : Int) : String
    text = dst.prefix == 0 ? "default#{dst.inet6? ? " (inet6)" : ""}" : dst.to_s
    fib.zero? ? text : "#{text} fib #{fib}"
  end
end
