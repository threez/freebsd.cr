require "./spec_helper"
require "../../src/freebsd/jail/all"

def routecmd(*args : String) : String
  output = IO::Memory.new
  Process.run("/usr/bin/netstat", args.to_a, output: output, error: Process::Redirect::Close)
  output.to_s
end

# Root-only (CI): routes on an epair of our own, never the VM's uplink.
describe "FreeBSD::Net routes (root)" do
  it "adds, looks up, replaces and deletes routes" do
    pending!("requires root") unless NET_ROOT
    with_cleanup do |created|
      a, _b = FreeBSD::Net.epair
      created << a
      a.update { address "192.0.2.1/24"; address "2001:db8::1/64"; up }

      route = FreeBSD::Net.add_route("198.51.100.0/24", "192.0.2.254")
      route.destination.to_s.should eq("198.51.100.0/24")
      route.gateway.should eq("192.0.2.254")
      route.interface.should eq(a.name)
      route.static?.should be_true
      FreeBSD::Net.route_to("198.51.100.7").try(&.gateway).should eq("192.0.2.254")
      routecmd("-rn", "-f", "inet").should match(/198\.51\.100\.0\/24\s+192\.0\.2\.254\s+UGS/)
      expect_raises(FreeBSD::Net::ExistsError) { FreeBSD::Net.add_route("198.51.100.0/24", "192.0.2.253") }

      replaced = FreeBSD::Net.add_route("198.51.100.0/24", "192.0.2.253", replace: true)
      replaced.gateway.should eq("192.0.2.253")
      FreeBSD::Net.delete_route("198.51.100.0/24")
      FreeBSD::Net.route?("198.51.100.0/24").should be_nil
      expect_raises(FreeBSD::Net::NotFoundError) { FreeBSD::Net.delete_route("198.51.100.0/24") }

      direct = FreeBSD::Net.add_route("203.0.113.0/24", interface: a)
      direct.gateway.should be_nil
      direct.interface.should eq(a.name)
      FreeBSD::Net.delete_route(direct)

      hole = FreeBSD::Net.add_route("233.252.0.0/24", kind: :blackhole)
      hole.blackhole?.should be_true
      routecmd("-rn", "-f", "inet").should match(/233\.252\.0\.0\/24\s+\S+\s+[A-Z]*B[A-Z]*\s/)
      FreeBSD::Net.delete_route(hole)
      reject = FreeBSD::Net.add_route("233.252.1.0/24", kind: :reject, mtu: 1400)
      reject.reject?.should be_true
      reject.mtu.should eq(1400)
      FreeBSD::Net.delete_route(reject)

      six = FreeBSD::Net.add_route("2001:db8:1::/48", "2001:db8::ff")
      six.inet6?.should be_true
      six.gateway.should eq("2001:db8::ff")
      FreeBSD::Net.routes(family: :inet6).map(&.destination.to_s).should contain("2001:db8:1::/48")
      FreeBSD::Net.delete_route("2001:db8:1::/48")
      FreeBSD::Net.route?("2001:db8:1::/48").should be_nil
    end
  end

  it "puts a replaced route back when a later entry of the set fails" do
    pending!("requires root") unless NET_ROOT
    with_cleanup do |created|
      a, _b = FreeBSD::Net.epair
      created << a
      a.update { address "192.0.2.1/24"; up }
      FreeBSD::Net.add_route("198.51.100.0/24", "192.0.2.254")
      expect_raises(FreeBSD::Net::Error) do
        FreeBSD::Net.add_routes do
          route "198.51.100.0/24", via: "192.0.2.253", replace: true
          route "203.0.113.0/24", via: "192.0.2.77", interface: "crnosuch0"
        end
      end
      # the original route is back, not deleted and not the replacement
      FreeBSD::Net.route?("198.51.100.0/24").try(&.gateway).should eq("192.0.2.254")
      FreeBSD::Net.route?("203.0.113.0/24").should be_nil
    end
  end

  it "adds a set of routes all or nothing" do
    pending!("requires root") unless NET_ROOT
    with_cleanup do |created|
      a, _b = FreeBSD::Net.epair
      created << a
      a.update { address "192.0.2.1/24"; up }
      added = FreeBSD::Net.add_routes do
        route "198.51.100.0/24", via: "192.0.2.254"
        blackhole "203.0.113.0/24"
      end
      added.size.should eq(2)
      added.each { |route| FreeBSD::Net.delete_route(route) }

      expect_raises(FreeBSD::Net::Error) do
        FreeBSD::Net.add_routes do
          route "198.51.100.0/24", via: "192.0.2.254"
          route "198.51.101.0/24", interface: "crnone0"
        end
      end
      FreeBSD::Net.route?("198.51.100.0/24").should be_nil
    end
  end

  it "keeps routes per FIB" do
    pending!("requires root") unless NET_ROOT
    pending!("needs net.fibs >= 2") if FreeBSD::Net.fibs < 2
    with_cleanup do |created|
      a, _b = FreeBSD::Net.epair
      created << a
      a.update { address "192.0.2.1/24"; up }
      route = FreeBSD::Net.add_route("198.51.100.0/24", interface: a, fib: 1)
      route.fib.should eq(1)
      FreeBSD::Net.routes(fib: 1).map(&.destination.to_s).should contain("198.51.100.0/24")
      FreeBSD::Net.routes(fib: 0).map(&.destination.to_s).should_not contain("198.51.100.0/24")
      FreeBSD::Net.routes(fib: :all).any? { |r| r.fib == 1 && r.destination.to_s == "198.51.100.0/24" }.should be_true
      FreeBSD::Net.route?("198.51.100.0/24").should be_nil
      routecmd("-rn", "-F", "1", "-f", "inet").should contain("198.51.100.0/24")
      FreeBSD::Net.delete_route(route)
      FreeBSD::Net.route?("198.51.100.0/24", fib: 1).should be_nil
      expect_raises(FreeBSD::Net::InvalidError) { FreeBSD::Net.add_route("198.51.100.0/24", interface: a, fib: 999) }
    end
  end

  it "configures a vnet jail's network from its spec" do
    pending!("requires root") unless NET_ROOT
    with_cleanup do |created|
      a, b = FreeBSD::Net.epair
      created << a
      a.update { address "192.0.2.1/24"; up }
      spec = FreeBSD::Jail.spec("crroute#{Process.pid}") do
        path "/"
        allow :raw_sockets
        loopback
        vnet_interface b do
          address "192.0.2.2/24"
          up
        end
        default_route "192.0.2.1"
        routes do
          blackhole "203.0.113.0/24"
        end
      end
      spec.with do |jail|
        FreeBSD::Net.exists?(b.name).should be_false
        jail.in_vnet do
          FreeBSD::Net.interface("lo0").up?.should be_true
          FreeBSD::Net.interface("lo0").addresses.map(&.to_s).should contain("127.0.0.1/8")
          FreeBSD::Net.interface(b.name).addresses.map(&.to_s).should eq(["192.0.2.2/24"])
          FreeBSD::Net.default_route.try(&.gateway).should eq("192.0.2.1")
          FreeBSD::Net.route?("203.0.113.0/24").try(&.blackhole?).should be_true
          FreeBSD::Net.add_route("198.51.100.0/24", "192.0.2.254").interface.should eq(b.name)
        end
        # Host routes are untouched.
        FreeBSD::Net.route?("198.51.100.0/24").should be_nil
        captured = IO::Memory.new
        jail.run("/sbin/route", ["-n", "get", "default"], output: captured).success?.should be_true
        captured.to_s.should contain("gateway: 192.0.2.1")
        jail.run("/sbin/ping", ["-c", "1", "-t", "5", "192.0.2.1"]).success?.should be_true
      end
    end
  end

  it "refuses jails without a vnet" do
    pending!("requires root") unless NET_ROOT
    jail = FreeBSD::Jail.create("crnovnet#{Process.pid}") do
      path "/"
      persist
    end
    begin
      expect_raises(FreeBSD::Net::InvalidError, /no vnet/) { jail.in_vnet { FreeBSD::Net.routes } }
    ensure
      jail.remove
    end
    expect_raises(FreeBSD::Net::NotFoundError) { FreeBSD::Net.in_vnet(999_999) { } }
  end
end
