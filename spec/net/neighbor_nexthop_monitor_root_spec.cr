require "./spec_helper"

def arpcmd(*args : String) : String
  output = IO::Memory.new
  Process.run(args[0], args[1..].to_a, output: output, error: Process::Redirect::Close)
  output.to_s
end

# Root-only (CI): ARP/NDP entries, nexthop objects and change monitoring on
# an epair of our own.
describe "FreeBSD::Net neighbors (root)" do
  it "adds, lists and deletes ARP and NDP entries" do
    pending!("requires root") unless NET_ROOT
    with_cleanup do |created|
      a, _b = FreeBSD::Net.epair
      created << a
      a.update { address "192.0.2.1/24"; address "2001:db8::1/64"; up }

      entry = FreeBSD::Net.add_neighbor("192.0.2.9", "02:00:00:00:00:09", a)
      entry.address.should eq("192.0.2.9")
      entry.mac.to_s.should eq("02:00:00:00:00:09")
      entry.interface.should eq(a.name)
      entry.permanent?.should be_true
      arpcmd("/usr/sbin/arp", "-an").should match(/\(192\.0\.2\.9\) at 02:00:00:00:00:09 on #{a.name} permanent/)
      expect_raises(FreeBSD::Net::ExistsError) { FreeBSD::Net.add_neighbor("192.0.2.9", "02:00:00:00:00:0a", a) }
      FreeBSD::Net.add_neighbor("192.0.2.9", "02:00:00:00:00:0a", a, replace: true).mac.to_s.should eq("02:00:00:00:00:0a")

      six = FreeBSD::Net.add_neighbor("2001:db8::9", "02:00:00:00:00:19", a.name)
      six.inet6?.should be_true
      FreeBSD::Net.neighbors(family: :inet6, interface: a).map(&.address).should contain("2001:db8::9")
      FreeBSD::Net.neighbors(interface: a).map(&.address).should contain("192.0.2.9")
      FreeBSD::Net.neighbors.map(&.address).should contain("2001:db8::9")

      FreeBSD::Net.delete_neighbor("192.0.2.9", a)
      FreeBSD::Net.delete_neighbor("2001:db8::9", a)
      FreeBSD::Net.neighbor?("192.0.2.9", a).should be_nil
      expect_raises(FreeBSD::Net::NotFoundError) { FreeBSD::Net.delete_neighbor("192.0.2.9", a) }
    end
  end
end

describe "FreeBSD::Net nexthop objects (root)" do
  it "adds nexthops and groups, routes through them and deletes them" do
    pending!("requires root") unless NET_ROOT
    with_cleanup do |created|
      a, _b = FreeBSD::Net.epair
      created << a
      a.update { address "192.0.2.1/24"; up }
      ids = [] of UInt32
      begin
        one = FreeBSD::Net.add_nexthop("192.0.2.254", interface: a, id: 4101)
        ids << one.id
        one.id.should eq(4101)
        one.gateway.should eq("192.0.2.254")
        one.interface.should eq(a.name)
        two = FreeBSD::Net.add_nexthop("192.0.2.253", interface: a)
        ids << two.id
        two.id.should be > 0
        # 15.1's newnhop() cannot make blackhole nexthops (see add_nexthop).
        begin
          hole = FreeBSD::Net.add_nexthop(blackhole: true, id: 4103)
          ids << hole.id
          hole.blackhole?.should be_true
        rescue ex : FreeBSD::Net::InvalidError
          ex.errno.should eq(Errno::EAFNOSUPPORT)
          ex.message.to_s.should contain("blackhole nexthop")
        end
        group = FreeBSD::Net.add_nexthop_group({4101 => 1, two.id.to_i32 => 3}, id: 4104)
        ids << group.id
        group.group.should eq([{4101_u32, 1_u8}, {two.id, 3_u8}])
        FreeBSD::Net.nexthops.map(&.id).should contain(4104)
        FreeBSD::Net.nexthop?(4101).try(&.gateway).should eq("192.0.2.254")
        expect_raises(FreeBSD::Net::ExistsError) { FreeBSD::Net.add_nexthop("192.0.2.252", interface: a, id: 4101) }

        route = FreeBSD::Net.add_route("198.51.100.0/24", nexthop: 4101)
        route.gateway.should eq("192.0.2.254")
        route.nexthop_id.should eq(4101)
        FreeBSD::Net.delete_route(route)

        FreeBSD::Net.nexthops(kernel: true).should_not be_empty
      ensure
        ids.reverse_each { |id| FreeBSD::Net.delete_nexthop(id) rescue nil }
      end
      FreeBSD::Net.nexthop?(4101).should be_nil
      expect_raises(FreeBSD::Net::NotFoundError) { FreeBSD::Net.delete_nexthop(4101) }
    end
  end
end

describe FreeBSD::Net::Monitor do
  it "reports route and neighbor changes" do
    pending!("requires root") unless NET_ROOT
    with_cleanup do |created|
      a, _b = FreeBSD::Net.epair
      created << a
      a.update { address "192.0.2.1/24"; up }
      monitor = FreeBSD::Net.monitor(:routes, :neighbors)
      begin
        monitor.receive(10.milliseconds) # whatever bringing the epair up caused
        while monitor.receive(50.milliseconds)
        end

        FreeBSD::Net.add_route("198.51.100.0/24", "192.0.2.254")
        change = monitor.receive(5.seconds).should_not be_nil
        change.added?.should be_true
        change.route.try(&.destination.to_s).should eq("198.51.100.0/24")
        change.to_s.should start_with("add 198.51.100.0/24 via 192.0.2.254")

        FreeBSD::Net.delete_route("198.51.100.0/24")
        changes = [] of FreeBSD::Net::Change
        while change = monitor.receive(500.milliseconds)
          changes << change
        end
        changes.any? { |seen| seen.deleted? && seen.route.try(&.destination.to_s) == "198.51.100.0/24" }.should be_true

        FreeBSD::Net.add_neighbor("192.0.2.9", "02:00:00:00:00:09", a)
        changes.clear
        while change = monitor.receive(500.milliseconds)
          changes << change
        end
        changes.any? { |seen| seen.added? && seen.neighbor.try(&.address) == "192.0.2.9" }.should be_true
      ensure
        monitor.close
      end
      monitor.receive(10.milliseconds).should be_nil
    end
  end
end
