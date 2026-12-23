require "./spec_helper"
require "../../src/freebsd/jail/all"

# Root-only (CI): cloned interfaces, cross-checked against ifconfig(8).
describe "FreeBSD::Net interfaces (root)" do
  it "creates a bridge with a tap member, addresses and a new name" do
    pending!("requires root") unless NET_ROOT
    with_cleanup do |created|
      tap = FreeBSD::Net.create(:tap) { up }
      created << tap
      tap.kind.should eq("tap")
      tap.up?.should be_true

      name = "crbr#{Process.pid % 100000}"
      bridge = FreeBSD::Net.create(:bridge) do
        name name
        description "crystal bridge"
        member tap
        address "192.0.2.1/24"
        up
      end
      created << bridge
      bridge.name.should eq(name)
      bridge.kind.should eq("bridge")
      bridge.bridge?.should be_true
      bridge.up?.should be_true
      bridge.description.should eq("crystal bridge")
      bridge.members.should eq([tap.name])
      bridge.addresses.map(&.to_s).should eq(["192.0.2.1/24"])

      text = netcmd("ifconfig", name)
      text.should contain("member: #{tap.name}")
      text.should contain("inet 192.0.2.1 netmask 0xffffff00")
      text.should contain("description: crystal bridge")
      text.should match(/flags=[0-9a-f]+<UP/)
      FreeBSD::Net.interfaces.map(&.name).should contain(name)

      bridge.remove_member(tap)
      bridge.members.should be_empty
      netcmd("ifconfig", name).should_not contain("member:")
      expect_raises(FreeBSD::Net::Error) { bridge.add_member("crnone0") }
      expect_raises(FreeBSD::Net::InvalidError, /not a bridge/) { tap.members }

      bridge.update { remove_address "192.0.2.1/24" }
      bridge.addresses.should be_empty
      bridge.down
      bridge.up?.should be_false

      expect_raises(FreeBSD::Net::Error) { bridge.rename("lo0") }
    end
  end

  it "pins and removes static bridge addresses" do
    pending!("requires root") unless NET_ROOT
    with_cleanup do |created|
      tap = FreeBSD::Net.create(:tap) { up }
      created << tap
      bridge = FreeBSD::Net.create(:bridge) do
        member tap
        up
      end
      created << bridge
      mac = "02:00:00:aa:bb:01"
      bridge.add_static_address(tap, mac)
      entry = bridge.bridge_addresses.find { |e| e.mac.to_s == mac }.not_nil!
      entry.member.should eq(tap.name)
      entry.static.should be_true
      entry.sticky.should be_false
      netcmd("ifconfig", bridge.name, "addr").should match(/#{mac} \S+ #{tap.name} \d+ flags=1<STATIC>/)
      # pinning again (also to another MAC form) is accepted, a different MAC is a second entry
      bridge.add_static_address(tap.name, FreeBSD::Net::MACAddress.parse("02:00:00:aa:bb:02"))
      bridge.bridge_addresses.count(&.static).should eq(2)
      bridge.delete_address(mac)
      bridge.bridge_addresses.map(&.mac.to_s).should_not contain(mac)
      expect_raises(FreeBSD::Net::NotFoundError) { bridge.delete_address(mac) }
      expect_raises(FreeBSD::Net::Error) { bridge.add_static_address("crnone0", mac) }
      expect_raises(FreeBSD::Net::InvalidError) { bridge.add_static_address(tap, "nonsense") }
      expect_raises(FreeBSD::Net::InvalidError, /not a bridge/) { tap.bridge_addresses }
    end
  end

  it "sets MTU, MAC, description and addresses of a tap" do
    pending!("requires root") unless NET_ROOT
    with_cleanup do |created|
      tap = FreeBSD::Net.create(:tap)
      created << tap
      tap.up?.should be_false
      tap.update do
        mtu 1280
        mac "02:00:00:00:00:42"
        description "vm0 nic"
        address "198.51.100.7/24", "2001:db8::7/64"
        up
      end
      tap.mtu.should eq(1280)
      tap.mac.to_s.should eq("02:00:00:00:00:42")
      tap.description.should eq("vm0 nic")
      tap.addresses.map(&.to_s).should contain("198.51.100.7/24")
      tap.addresses.map(&.to_s).should contain("2001:db8::7/64")
      text = netcmd("ifconfig", tap.name)
      text.should contain("mtu 1280")
      text.should contain("ether 02:00:00:00:00:42")
      text.should contain("inet 198.51.100.7 netmask 0xffffff00")
      text.should contain("inet6 2001:db8::7 prefixlen 64")
      text.should contain("description: vm0 nic")

      tap.description = nil
      tap.description.should be_nil
      tap.remove_address("198.51.100.7/24")
      tap.addresses.map(&.to_s).should_not contain("198.51.100.7/24")

      old = tap.name
      tap.rename("crtap#{Process.pid % 10000}")
      FreeBSD::Net.exists?(old).should be_false
      netcmd("ifconfig", "-l").split.should contain(tap.name)
    end
  end

  it "creates epairs and vlans" do
    pending!("requires root") unless NET_ROOT
    with_cleanup do |created|
      a, b = FreeBSD::Net.epair
      created << a
      a.name.should end_with("a")
      b.name.should eq(a.name.rchop('a') + "b")
      a.kind.should eq("epair")

      vlan = FreeBSD::Net.create(:vlan, vlan: 42, parent: a) { up }
      created << vlan
      vlan.vlan_id.should eq(42)
      vlan.parent.should eq(a.name)
      vlan.kind.should eq("vlan")
      netcmd("ifconfig", vlan.name).should match(/vlan: 42 .*parent interface: #{a.name}/m)
      vlan.destroy
      FreeBSD::Net.exists?(vlan.name).should be_false

      a.destroy
      FreeBSD::Net.exists?(a.name).should be_false
      FreeBSD::Net.exists?(b.name).should be_false
      expect_raises(FreeBSD::Net::NotFoundError) { b.reload }
    end
  end

  it "moves an interface into a vnet jail and back" do
    pending!("requires root") unless NET_ROOT
    with_cleanup do |created|
      a, b = FreeBSD::Net.epair
      created << a
      jail = FreeBSD::Jail.create("crnet#{Process.pid}") do
        path "/"
        vnet
        persist
      end
      begin
        b.move_to(jail)
        FreeBSD::Net.exists?(b.name).should be_false
        listing = IO::Memory.new
        jail.run("/sbin/ifconfig", ["-l"], output: listing).success?.should be_true
        listing.to_s.split.should contain(b.name)

        back = FreeBSD::Net.reclaim(b.name, jail)
        back.name.should eq(b.name)
        FreeBSD::Net.exists?(b.name).should be_true
      ensure
        jail.remove
      end
    end
  end
end

describe "FreeBSD::Net bridge STP and member settings (root)" do
  it "sets and reads spanning tree, cache and member settings" do
    pending!("requires root") unless NET_ROOT
    with_cleanup do |created|
      tap1 = FreeBSD::Net.create(:tap) { up }
      tap2 = FreeBSD::Net.create(:tap) { up }
      created << tap1 << tap2
      bridge = FreeBSD::Net.create(:bridge) do
        member tap1, stp: true, edge: true, priority: 64, path_cost: 1000, max_addresses: 50
        member tap2, learning: false, private_port: true
        stp :stp, priority: 4096, hello_time: 1, forward_delay: 10, max_age: 15, hold_count: 3
        cache size: 500, timeout: 600
        up
      end
      created << bridge

      status = bridge.bridge_status
      status.protocol.should eq(FreeBSD::Net::StpProtocol::Stp)
      status.priority.should eq(4096)
      status.hello_time.should eq(1)
      status.forward_delay.should eq(10)
      status.max_age.should eq(15)
      status.hold_count.should eq(3)
      status.cache_size.should eq(500)
      status.cache_timeout.should eq(600)

      text = netcmd("ifconfig", bridge.name)
      text.should contain("id #{status.id} priority 4096 hellotime 1 fwddelay 10")
      text.should contain("maxage 15 holdcnt 3 proto stp maxaddr 500 timeout 600")
      text.should contain("root id #{status.root_id} priority #{status.root_priority} ifcost #{status.root_cost} port #{status.root_port}")

      first = bridge.bridge_member(tap1)
      first.stp?.should be_true
      first.flags.edge?.should be_true
      first.priority.should eq(64)
      first.path_cost.should eq(1000)
      first.max_addresses.should eq(50)
      member_line = text.lines.index(&.includes?("member: #{tap1.name} ")) || fail "no member line"
      text.lines[member_line].should match(/flags=[0-9a-f]+<[^>]*STP[^>]*>/)
      text.lines[member_line].should contain("EDGE")
      # a member's proto is the port's operational version, which follows later
      text.lines[member_line + 1].should contain("ifmaxaddr 50 port #{first.port} priority 64 path cost 1000 proto #{first.stp_protocol.to_s.downcase}")

      second = bridge.bridge_member(tap2)
      second.flags.learning?.should be_false
      second.flags.private?.should be_true
      second.flags.discover?.should be_true
      text.should match(/member: #{tap2.name} flags=[0-9a-f]+<[^>]*PRIVATE/)

      bridge.bridge_members.map(&.name).sort!.should eq([tap1.name, tap2.name].sort)
      bridge.members.sort.should eq([tap1.name, tap2.name].sort)

      bridge.configure_member(tap1, stp: false, path_cost: 0).stp?.should be_false
      bridge.update { configure_member tap2, learning: true, private_port: false }
      bridge.bridge_member(tap2).flags.learning?.should be_true
      bridge.configure_bridge(protocol: :rstp).protocol.should eq(FreeBSD::Net::StpProtocol::Rstp)
      netcmd("ifconfig", bridge.name).should contain("proto rstp")
      expect_raises(FreeBSD::Net::NotFoundError) { bridge.bridge_member("lo0") }
    end
  end
end

describe "FreeBSD::Net bridge VLAN filtering (root)" do
  it "filters by VLAN with untagged and tagged members" do
    pending!("requires root") unless NET_ROOT
    with_cleanup do |created|
      tap1 = FreeBSD::Net.create(:tap) { up }
      tap2 = FreeBSD::Net.create(:tap) { up }
      created << tap1 << tap2
      bridge = FreeBSD::Net.create(:bridge) do
        member tap1
        member tap2
        vlan_filtering default_pvid: 5
        member_vlans tap1, untagged: 10, tagged: 20..22
        up
      end
      created << bridge

      bridge.bridge_vlan_filtering?.should be_true
      bridge.bridge_default_qinq?.should be_false
      bridge.bridge_default_pvid.should eq(5)
      vlans = bridge.bridge_member_vlans(tap1)
      vlans.untagged.should eq(10)
      vlans.tagged.should eq([20, 21, 22])
      vlans.qinq.should be_false
      vlans.protocol.should eq(0x8100)
      bridge.bridge_member(tap1).pvid.should eq(10)

      text = netcmd("ifconfig", bridge.name)
      text.should contain("VLANFILTER")
      text.should contain("defuntagged=5")
      member_text = text.lines.skip_while { |line| !line.includes?("member: #{tap1.name} ") }.first(3).join
      member_text.should contain("untagged 10")
      member_text.should contain("tagged 20-22")

      vlans = bridge.configure_member_vlans(tap1, add_tagged: [30], remove_tagged: [21], qinq: true, protocol: :dot1ad)
      vlans.tagged.should eq([20, 22, 30])
      vlans.qinq.should be_true
      vlans.protocol.should eq(0x88a8)
      bridge.configure_member_vlans(tap1, untagged: 0, tagged: [] of Int32).should eq(
        FreeBSD::Net::BridgeMemberVlans.new(nil, [] of UInt16, true, 0x88a8_u16))

      expect_raises(FreeBSD::Net::InvalidError, /4094/) { bridge.configure_member_vlans(tap2, tagged: [4095]) }
      bridge.configure_bridge_vlans(filtering: false, default_qinq: true, default_pvid: 0)
      bridge.bridge_vlan_filtering?.should be_false
      bridge.bridge_default_qinq?.should be_true
      bridge.bridge_default_pvid.should be_nil
      # The kernel keeps a member's VLAN set while filtering is off; it
      # applies once filtering is on again.
      bridge.configure_member_vlans(tap2, tagged: [7]).tagged.should eq([7])
    end
  end
end
