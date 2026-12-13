require "./spec_helper"
require "../../src/freebsd/jail"
require "../../src/freebsd/pf"

# Root-only (CI): netgraph with jails and pf. A bridge links an eiface on
# the host to an eiface moved into a vnet jail; the host pings the jail,
# then a pf rule on the host eiface blocks it. pf's main rule set only
# calls this run's anchor and the rule matches the eiface only.
describe "FreeBSD::Netgraph with jails and pf (root)" do
  it "connects a vnet jail through an ng_bridge and filters it with pf" do
    pending!("requires root") unless NETGRAPH_ROOT
    pending!("the main pf rule set is not empty; not touching it") if FreeBSD::PF.available? && !FreeBSD::PF.rules("").empty?
    Process.run("/sbin/kldload", ["-n", "pf"])
    suffix = Process.pid % 10000
    bridge = FreeBSD::Netgraph::Bridge.create(ng_name("jsw")) do
      eiface "crhost#{suffix}"
      eiface "crjail#{suffix}"
    end
    host_if = "crhost#{suffix}"
    jail_if = "crjail#{suffix}"
    jail = FreeBSD::Jail.create("crng#{Process.pid}") do
      path "/"
      vnet
      persist
    end
    anchor = "crng_#{Process.pid}"
    pf_was_running = FreeBSD::PF.running?
    begin
      FreeBSD::Net.interface(host_if).update { address "10.199.0.1/24"; up }
      FreeBSD::Net.interface(jail_if).move_to(jail)
      FreeBSD::Net.exists?(jail_if).should be_false
      configure = IO::Memory.new
      jail.run("/sbin/ifconfig", [jail_if, "inet", "10.199.0.2/24", "up"], output: configure, error: configure)
        .success?.should be_true

      ping?("10.199.0.2").should be_true
      bridge.stats(bridge.links.first.name).should match(/recvPackets=[1-9]/)

      FreeBSD::PF.load { anchor "#{anchor}/*" }
      FreeBSD::PF.enable
      FreeBSD::PF.load(anchor: "#{anchor}/icmp") do
        block :in, quick: true, on: host_if, proto: :icmp, label: "crng"
        block :out, quick: true, on: host_if, proto: :icmp, label: "crng"
      end
      ping?("10.199.0.2").should be_false
      FreeBSD::PF.rules("#{anchor}/icmp").sum(&.evaluations).should be > 0

      FreeBSD::PF.flush("#{anchor}/icmp")
      ping?("10.199.0.2").should be_true
    ensure
      FreeBSD::PF.flush("#{anchor}/icmp") rescue nil
      FreeBSD::PF.flush("") rescue nil
      FreeBSD::PF.disable unless pf_was_running rescue nil
      FreeBSD::Net.reclaim(jail_if, jail) rescue nil
      jail.remove
      bridge.destroy
    end
    FreeBSD::Net.exists?(host_if).should be_false
  end
end
