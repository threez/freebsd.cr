require "./spec_helper"
require "../../src/freebsd/jail/all"

# Root-only (CI): vxlan and epair interfaces of our own. Tunnels run over
# 127.0.0.x, never over the primary interface, and no routes are touched.
describe "FreeBSD::Net VXLAN (root)" do
  it "creates, reads, changes and destroys a unicast vxlan interface" do
    pending!("requires root") unless NET_ROOT
    with_cleanup do |created|
      vx = FreeBSD::Net.create(:vxlan) do
        vxlan_id 108
        vxlan_local "127.0.0.1"
        vxlan_remote "127.0.0.2"
        vxlan_local_port 47891
        vxlan_remote_port 47892
        vxlan_ttl 7
        vxlan_learn false
        vxlan_timeout 300
        vxlan_max_addresses 50
        vxlan_port_range 50000, 50100
        mtu 1400
        up
      end
      created << vx
      vx.kind.should eq("vxlan")
      vx.vxlan?.should be_true
      vx.up?.should be_true
      vx.mtu.should eq(1400)

      config = vx.vxlan
      config.vni.should eq(108)
      config.local.try(&.ip).should eq("127.0.0.1")
      config.remote.try(&.ip).should eq("127.0.0.2")
      config.local_port.should eq(47891)
      config.remote_port.should eq(47892)
      config.ttl.should eq(7)
      config.learn?.should be_false
      config.timeout.should eq(300)
      config.max_entries.should eq(50)
      config.port_min.should eq(50000)
      config.port_max.should eq(50100)
      config.multicast?.should be_false
      config.device.should be_nil

      # up opened the UDP socket on the local address.
      netcmd("/usr/bin/sockstat", "-l", "-4", "-P", "udp", "-p", "47891").should contain(":47891")

      # ifconfig sees the same.
      netcmd("ifconfig", vx.name).should contain("vni 108")

      # The id and addresses are fixed while the interface is up.
      expect_raises(FreeBSD::Net::BusyError) { vx.update { vxlan_id 109 } }
      vx.update do
        down
        vxlan_id 109
        vxlan_remote "127.0.0.3"
        up
      end
      vx.vxlan.vni.should eq(109)
      vx.vxlan.remote.try(&.ip).should eq("127.0.0.3")

      # Static forwarding entries, readable through the sysctl dump.
      vx.vxlan_add_entry("02:00:00:00:00:09", "127.0.0.9")
      vx.vxlan_add_entry("02:00:00:00:00:0a", "127.0.0.10")
      entries = vx.vxlan_entries
      entries.sort_by(&.mac.to_s).map { |entry| {entry.mac.to_s, entry.address.ip, entry.static?} }.should eq([
        {"02:00:00:00:00:09", "127.0.0.9", true},
        {"02:00:00:00:00:0a", "127.0.0.10", true},
      ])
      vx.vxlan.entry_count.should eq(2)
      vx.vxlan_remove_entry("02:00:00:00:00:09")
      vx.vxlan_entries.map(&.mac.to_s).should eq(["02:00:00:00:00:0a"])
      expect_raises(FreeBSD::Net::NotFoundError) { vx.vxlan_remove_entry("02:00:00:00:00:09") }
      vx.vxlan_flush(all: true)
      vx.vxlan_entries.should be_empty

      vx.destroy
      FreeBSD::Net.exists?(vx.name).should be_false
    end
  end

  it "configures a multicast endpoint over a device" do
    pending!("requires root") unless NET_ROOT
    with_cleanup do |created|
      a, _ = FreeBSD::Net.epair
      created << a
      vx = FreeBSD::Net.create(:vxlan) do
        vxlan_id 42
        vxlan_local "127.0.0.1"
        vxlan_group "224.0.2.6"
        vxlan_dev a
      end
      created << vx
      config = vx.vxlan
      config.multicast?.should be_true
      config.remote.try(&.ip).should eq("224.0.2.6")
      # The kernel does not report the multicast device back for this setup
      # (ifconfig(8) does not show it either), so `device` stays nil.
    end
  end

  it "refuses vxlan commands on other interfaces" do
    pending!("requires root") unless NET_ROOT
    with_cleanup do |created|
      tap = FreeBSD::Net.create(:tap)
      created << tap
      tap.vxlan?.should be_false
      expect_raises(FreeBSD::Net::InvalidError, /not a vxlan/) { tap.vxlan }
    end
  end

  it "rolls back a vxlan whose settings are refused" do
    pending!("requires root") unless NET_ROOT
    before = FreeBSD::Net.interfaces.map(&.name)
    # A static forwarding entry needs a remote of its family first: the
    # kernel refuses it (EAFNOSUPPORT) after the interface was created.
    expect_raises(FreeBSD::Net::InvalidError) do
      FreeBSD::Net.create(:vxlan) do
        vxlan_id 7
        vxlan_entry "02:00:00:00:00:09", "127.0.0.9"
      end
    end
    FreeBSD::Net.interfaces.map(&.name).should eq(before)
  end

  it "applies vxlan settings to an interface inside a vnet jail" do
    pending!("requires root") unless NET_ROOT
    with_cleanup do |created|
      vx = FreeBSD::Net.create(:vxlan)
      created << vx
      spec = FreeBSD::Jail.spec("crvx#{Process.pid}") do
        path "/"
        loopback
        vnet_interface vx do
          vxlan_id 77
          vxlan_local "127.0.0.1"
          vxlan_remote "127.0.0.2"
          vxlan_local_port 47893
          up
        end
      end
      spec.with do |jail|
        FreeBSD::Net.exists?(vx.name).should be_false
        jail.in_vnet do
          config = FreeBSD::Net.interface(vx.name).vxlan
          config.vni.should eq(77)
          config.local_port.should eq(47893)
        end
      end
    end
  end
end

describe "FreeBSD::Net interface groups (root)" do
  it "adds and removes groups and reads their members" do
    pending!("requires root") unless NET_ROOT
    with_cleanup do |created|
      a, b = FreeBSD::Net.epair
      created << a
      before = FreeBSD::Net.groups

      a.add_group("crdmz")
      a.groups.should contain("crdmz")
      a.groups.should contain("epair")
      a.in_group?("crdmz").should be_true
      FreeBSD::Net.group_members("crdmz").should eq([a.name])
      FreeBSD::Net.group?("crdmz").should be_true
      FreeBSD::Net.groups.should contain("crdmz")
      netcmd("ifconfig", a.name).should contain("crdmz")
      netcmd("ifconfig", "-g", "crdmz").split.should eq([a.name])
      expect_raises(FreeBSD::Net::ExistsError) { a.add_group("crdmz") }

      b.add_group("crdmz")
      FreeBSD::Net.group_members("crdmz").sort.should eq([a.name, b.name].sort)
      FreeBSD::Net.group_interfaces("crdmz").map(&.name).sort!.should eq([a.name, b.name].sort)

      a.remove_group("crdmz")
      a.in_group?("crdmz").should be_false
      expect_raises(FreeBSD::Net::NotFoundError) { a.remove_group("crdmz") }
      FreeBSD::Net.group_members("crdmz").should eq([b.name])

      # The group disappears with its last member.
      b.remove_group("crdmz")
      FreeBSD::Net.group?("crdmz").should be_false
      # (an interface of an earlier example can be reclaimed late and add its
      # driver group: only this example's group must be gone)
      FreeBSD::Net.groups.should_not contain("crdmz")
      (FreeBSD::Net.groups - %w[vxlan]).should eq(before - %w[vxlan])
    end
  end

  it "joins groups from the create block, and leaves them from update" do
    pending!("requires root") unless NET_ROOT
    with_cleanup do |created|
      bridge = FreeBSD::Net.create(:bridge) { group "crtenant", "crother" }
      created << bridge
      bridge.groups.should contain("crtenant")
      bridge.groups.should contain("crother")
      FreeBSD::Net.group_members("crtenant").should eq([bridge.name])
      bridge.update { remove_group "crother"; group "crtenant" } # joining twice is fine
      bridge.groups.should_not contain("crother")
      bridge.groups.should contain("crtenant")
    end
  end

  it "forgets groups when the interface is destroyed" do
    pending!("requires root") unless NET_ROOT
    tap = FreeBSD::Net.create(:tap) { group "crgone" }
    FreeBSD::Net.group?("crgone").should be_true
    tap.destroy
    FreeBSD::Net.group?("crgone").should be_false
  end
end
