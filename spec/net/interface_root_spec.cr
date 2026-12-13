require "./spec_helper"
require "../../src/freebsd/jail"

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
      text.should match(/flags=\h+<UP/)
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
      expect_raises(FreeBSD::Net::ExistsError) { tap.add_address("2001:db8::7/64") }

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
      vlan.parent_index.should eq(a.index)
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
