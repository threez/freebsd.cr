require "./spec_helper"
require "../../src/freebsd/jail/all"
require "../../src/freebsd/pf"

private def vnet_jail(tag : String) : FreeBSD::Jail::Handle
  FreeBSD::Jail.create("crng#{tag}#{Process.pid}") do
    path "/"
    vnet
    persist
  end
end

# Configures an interface that was moved into `jail`.
private def configure_in_jail(jail : FreeBSD::Jail::Handle, ifname : String, address : String) : Nil
  output = IO::Memory.new
  status = jail.run("/sbin/ifconfig", [ifname, "inet", address, "up"], output: output, error: output)
  raise "ifconfig in the jail failed: #{output}" unless status.success?
end

# Root-only (CI): netgraph with vnet jails and pf.
describe "FreeBSD::Netgraph with jails and pf (root)" do
  # The netgraph epair: two eifaces connected back to back. The host pings
  # the end inside a vnet jail, then a pf rule on the host end blocks it.
  # pf's main rule set only calls this run's anchor; the rule matches the
  # host end only.
  it "connects a vnet jail over an eiface pair and filters it with pf" do
    pending!("requires root") unless NETGRAPH_ROOT
    Process.run("/sbin/kldload", ["-n", "pf"])
    pending!("the main pf rule set is not empty; not touching it") unless FreeBSD::PF.rules("").empty?
    suffix = Process.pid % 10000
    host_if, jail_if = FreeBSD::Netgraph.eiface_pair({"crph#{suffix}", "crpj#{suffix}"})
    jail = vnet_jail("p")
    anchor = "crng_#{Process.pid}"
    pf_was_running = FreeBSD::PF.running?
    begin
      FreeBSD::Netgraph.eiface_peer(host_if).should eq(jail_if)
      FreeBSD::Netgraph.eiface_peer(jail_if).should eq(host_if)

      FreeBSD::Net.interface(host_if).update { address "10.198.0.1/24"; up }
      FreeBSD::Net.interface(jail_if).move_to(jail)
      FreeBSD::Net.exists?(jail_if).should be_false
      configure_in_jail(jail, jail_if, "10.198.0.2/24")

      ping?("10.198.0.2").should be_true

      FreeBSD::PF.load { anchor "#{anchor}/*" }
      FreeBSD::PF.enable
      FreeBSD::PF.load(anchor: "#{anchor}/icmp") do
        block :in, quick: true, on: host_if, proto: :icmp, label: "crng"
        block :out, quick: true, on: host_if, proto: :icmp, label: "crng"
      end
      ping?("10.198.0.2").should be_false
      FreeBSD::PF.rules("#{anchor}/icmp").sum(&.evaluations).should be > 0

      FreeBSD::PF.flush("#{anchor}/icmp")
      ping?("10.198.0.2").should be_true
    ensure
      FreeBSD::PF.flush("#{anchor}/icmp") rescue nil
      FreeBSD::PF.flush("", main: true) rescue nil
      FreeBSD::PF.disable unless pf_was_running rescue nil
      FreeBSD::Net.reclaim(jail_if, jail) rescue nil
      jail.remove
      FreeBSD::Netgraph.destroy_eiface_pair(host_if) rescue nil
    end
    FreeBSD::Net.exists?(host_if).should be_false
    FreeBSD::Net.exists?(jail_if).should be_false
  end

  # The jng(8) layout: eifaces on an ng_bridge, one of them in a vnet jail.
  it "connects a vnet jail through an ng_bridge" do
    pending!("requires root") unless NETGRAPH_ROOT
    suffix = Process.pid % 10000
    host_if = "crbh#{suffix}"
    jail_if = "crbj#{suffix}"
    bridge = FreeBSD::Netgraph::Bridge.create(ng_name("jsw")) do
      eiface host_if
      eiface jail_if
    end
    jail = vnet_jail("b")
    begin
      FreeBSD::Net.interface(host_if).update { address "10.199.0.1/24"; up }
      FreeBSD::Net.interface(jail_if).move_to(jail)
      configure_in_jail(jail, jail_if, "10.199.0.2/24")
      ping?("10.199.0.2").should be_true
      bridge.links.map { |hook| bridge.stats(hook.name) }.join.should match(/recvPackets=[1-9]/)
    ensure
      FreeBSD::Net.reclaim(jail_if, jail) rescue nil
      jail.remove
      bridge.destroy
    end
    FreeBSD::Net.exists?(host_if).should be_false
  end
  # An eiface is an ordinary Ethernet interface, so it can be a member of a
  # classic if_bridge too: the host end of an eiface pair joins an
  # if_bridge that carries the host address; the other end is in a jail.
  it "makes an eiface a member of an if_bridge" do
    pending!("requires root") unless NETGRAPH_ROOT
    suffix = Process.pid % 10000
    host_if, jail_if = FreeBSD::Netgraph.eiface_pair({"crih#{suffix}", "crij#{suffix}"})
    jail = vnet_jail("i")
    created = [] of FreeBSD::Net::Interface
    begin
      FreeBSD::Net.interface(host_if).up
      bridge = FreeBSD::Net.create(:bridge) do
        member host_if
        address "10.197.0.1/24"
        up
      end
      created << bridge
      bridge.members.should eq([host_if])
      ngcmd("ifconfig", bridge.name).should contain("member: #{host_if}")
      FreeBSD::Net.interface(jail_if).move_to(jail)
      configure_in_jail(jail, jail_if, "10.197.0.2/24")
      ping?("10.197.0.2").should be_true
    ensure
      created.each { |iface| iface.destroy rescue nil }
      FreeBSD::Net.reclaim(jail_if, jail) rescue nil
      jail.remove
      FreeBSD::Netgraph.destroy_eiface_pair(host_if) rescue nil
    end
    FreeBSD::Net.exists?(host_if).should be_false
  end
end
