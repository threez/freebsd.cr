require "./spec_helper"

# Works without root: rtnetlink dumps and lookups are open to everyone.
describe "FreeBSD::Net routes (reading)" do
  it "lists the routing table like netstat" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    routes = FreeBSD::Net.routes
    routes.should_not be_empty
    loopback = routes.find { |route| route.destination.to_s == "127.0.0.1/32" }
    loopback.should_not be_nil
    loopback.try(&.interface).should eq("lo0")
    loopback.try(&.host?).should be_true
    loopback.try(&.fib).should eq(0)
    routes.all? { |route| route.fib == 0 }.should be_true
    FreeBSD::Net.routes(family: :inet).none?(&.inet6?).should be_true
    FreeBSD::Net.routes(family: :inet6).all?(&.inet6?).should be_true
    FreeBSD::Net.routes(fib: :all).size.should be >= routes.size
    FreeBSD::Net.fibs.should be >= 1
  end

  it "finds the default route that route(8) shows" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    captured = IO::Memory.new
    shown = Process.run("/sbin/route", ["-n", "get", "default"], output: captured, error: Process::Redirect::Close)
    gateway = captured.to_s[/gateway: (\S+)/, 1]?
    route = FreeBSD::Net.default_route
    if shown.success? && gateway
      route.should_not be_nil
      route.try(&.default?).should be_true
      route.try(&.gateway).should eq(gateway)
    else
      route.should be_nil
    end
  end

  it "looks up the route to an address" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    route = FreeBSD::Net.route_to("127.0.0.1")
    route.should_not be_nil
    route.try(&.interface).should eq("lo0")
    FreeBSD::Net.route?("127.0.0.1").try(&.destination.to_s).should eq("127.0.0.1/32")
    FreeBSD::Net.route?("198.51.100.0/24").should be_nil
  end

  it "rejects bad arguments before talking to the kernel" do
    expect_raises(FreeBSD::Net::InvalidError, /needs a gateway, an interface or a nexthop/) { FreeBSD::Net.add_route("192.0.2.0/24") }
    expect_raises(FreeBSD::Net::InvalidError, /route kind/) { FreeBSD::Net.add_route("192.0.2.0/24", "192.0.2.1", kind: :weird) }
    expect_raises(FreeBSD::Net::InvalidError, /family/) { FreeBSD::Net.routes(family: :ipx) }
    expect_raises(FreeBSD::Net::InvalidError, /fib/) { FreeBSD::Net.routes(fib: :some) }
    expect_raises(FreeBSD::Net::InvalidError) { FreeBSD::Net.add_route("192.0.2.0/33", "192.0.2.1") }
  end
end

describe FreeBSD::Net::Routes do
  it "records routes and checks addresses" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    routes = FreeBSD::Net::Routes.new(2)
    routes.default "192.0.2.1"
    routes.route "10.0.0.0/8", via: "192.0.2.254", mtu: 1400
    routes.route "198.51.100.0/24", interface: "bridge0", fib: 0
    routes.blackhole "203.0.113.0/24"
    routes.reject "233.252.0.0/24"
    routes.default "fe80::1%epair0b"
    entries = routes.entries
    entries.map(&.destination).should eq(["default", "10.0.0.0/8", "198.51.100.0/24", "203.0.113.0/24", "233.252.0.0/24", "default"])
    entries.map(&.fib).should eq([2, 2, 0, 2, 2, 2])
    entries[0].replace.should be_true
    entries[1].mtu.should eq(1400)
    entries[2].interface.should eq("bridge0")
    entries[3].kind.should eq(FreeBSD::Net::Route::Kind::Blackhole)
    entries[4].kind.should eq(FreeBSD::Net::Route::Kind::Prohibit)
    expect_raises(FreeBSD::Net::InvalidError, /via: or interface:/) { routes.route "10.0.0.0/8" }
    expect_raises(FreeBSD::Net::InvalidError) { routes.route "10.0.0.0/8", via: "not-an-ip" }
    expect_raises(FreeBSD::Net::InvalidError) { routes.blackhole "10.0.0/40" }
  end

  it "normalizes destinations like route(8)" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    FreeBSD::Net.parse_destination("10.1.2.3/8").to_s.should eq("10.0.0.0/8")
    FreeBSD::Net.parse_destination("10.255.2.3/12").to_s.should eq("10.240.0.0/12")
    FreeBSD::Net.parse_destination("192.0.2.7").to_s.should eq("192.0.2.7/32")
    FreeBSD::Net.parse_destination("default").to_s.should eq("0.0.0.0/0")
    FreeBSD::Net.parse_destination("default", FreeBSD::Net::AF_INET6).to_s.should eq("::/0")
    FreeBSD::Net.parse_destination("2001:db8:1:2::5/48").to_s.should eq("2001:db8:1::/48")
    FreeBSD::Net.split_scope("fe80::1%em0").should eq({"fe80::1", "em0"})
    FreeBSD::Net.split_scope("192.0.2.1").should eq({"192.0.2.1", nil})
  end

  it "formats routes like ip route" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    flags = FreeBSD::Net::RouteFlags::Gateway | FreeBSD::Net::RouteFlags::Static
    default = FreeBSD::Net::Route.new(FreeBSD::Net.parse_destination("default"), "192.0.2.1", 1_u32, "em0", 0_u32,
      FreeBSD::Net::Route::Kind::Unicast, flags, 4_u8)
    default.to_s.should eq("default via 192.0.2.1 dev em0")
    default.default?.should be_true
    default.static?.should be_true
    hole = FreeBSD::Net::Route.new(FreeBSD::Net.parse_destination("203.0.113.0/24"), nil, 2_u32, "lo0", 1_u32,
      FreeBSD::Net::Route::Kind::Blackhole, FreeBSD::Net::RouteFlags::Blackhole, 4_u8, mtu: 1400_u32)
    hole.to_s.should eq("203.0.113.0/24 blackhole dev lo0 fib 1 mtu 1400")
    hole.blackhole?.should be_true
    hole.reject?.should be_false
  end
end
