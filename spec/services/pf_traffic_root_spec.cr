require "../spec_helper"
require "../../src/freebsd/services/pf"
require "../support/pf_traffic"

# Root-only (CI): the jail rules of the pf service on real packets between two
# vnet jails (see PfTraffic), the hosted one and the outside.
private alias PftSvc = FreeBSD::Services::PF

{% if flag?(:freebsd) %}
  describe "FreeBSD::Services::PF jail rules on real traffic (root)" do
    it "maps a binat both ways and opens only the ingress ports" do
      next unless LibC.getuid == 0
      FreeBSD::Kld.ensure_loaded("pf")
      next unless FreeBSD::PF.available?
      pending!("the main rule set is not empty; not touching it") unless FreeBSD::PF.rules("").empty?
      was_running = FreeBSD::PF.running?
      anchor = "crpft#{Process.pid}"
      none = [] of PftSvc::Forward
      PfTraffic.with_network do |uplink, bridge, inner, outer|
        policy = PftSvc::Policy.new(anchor: anchor, uplink: uplink, bridge: bridge, network: "10.66.0.0/24",
          gateway: "10.66.0.1", nat_out: true, protect_network: true, ingress_ports: [8080..8081], max_ingress: 4,
          binat_externals: ["192.0.2.21"], max_binats: 1)
        server = PftSvc::Server.new(policy)
        FreeBSD::PF.load(policy.main_definition, anchor: "")
        FreeBSD::PF.enable
        # 192.0.2.21 is outside the outer jail's /28: it goes to its default gateway, the host.
        server.apply(none, [] of PftSvc::Guest, [PftSvc::Ingress.new("tcp", 8080, 8080, "10.66.0.2", [] of String)],
          [PftSvc::Binat.new("192.0.2.21", "10.66.0.2")])

        PfTraffic.peer(outer, inner, "10.66.0.2", "192.0.2.21", 8080).should eq("192.0.2.10")  # in: the external address reaches the jail
        PfTraffic.peer(outer, inner, "10.66.0.2", "192.0.2.21", 8081).should be_nil            # no ingress for this port
        PfTraffic.peer(inner, outer, "192.0.2.10", "192.0.2.10", 9090).should eq("192.0.2.21") # out: the jail is seen as it

        server.apply(none, [] of PftSvc::Guest,
          [PftSvc::Ingress.new("tcp", 8080, 8080, "10.66.0.2", ["198.51.100.0/24"])], [] of PftSvc::Binat)
        PfTraffic.peer(outer, inner, "10.66.0.2", "10.66.0.2", 8080).should be_nil            # not one of the sources
        PfTraffic.peer(inner, outer, "192.0.2.10", "192.0.2.10", 9090).should eq("192.0.2.1") # plain NAT again
      ensure
        FreeBSD::PF.flush(anchor) rescue nil
        FreeBSD::PF.flush("", main: true)
        FreeBSD::PF.disable unless was_running
      end
    end
  end
{% end %}
