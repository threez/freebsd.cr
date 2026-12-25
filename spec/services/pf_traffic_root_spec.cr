require "../spec_helper"
require "../../src/freebsd/services/pf"

# Root-only (CI): the jail rules of the pf service on real packets. A vnet jail
# is the hosted jail, another one the outside, the host routes between them:
#
#   guest jail 10.66.0.2 -- (bridge side) host (uplink side) -- 192.0.2.10 outside jail
#
# The rules only match the two epairs, so the VM's own network is not affected.
private alias PftSvc = FreeBSD::Services::PF

private PFT_PATHS = {"jail" => "/usr/sbin/jail", "jexec" => "/usr/sbin/jexec", "ifconfig" => "/sbin/ifconfig",
                     "sysctl" => "/sbin/sysctl"}

private def pft_run(*args : String) : String
  output = IO::Memory.new
  status = Process.run(PFT_PATHS[args[0]], args[1..].to_a, output: output, error: output)
  raise "#{args.join(' ')}: #{output}" unless status.success?
  output.to_s.strip
end

# What a listener in *server* sees when *client* connects to *address*:*port*:
# the peer address, or nil when the connection does not get through.
private def pft_peer(client : String, server : String, listen : String, address : String, port : Int32) : String?
  log = File.tempname("crpft")
  listener = Process.new("/usr/sbin/jexec", [server, "/usr/bin/nc", "-nvlw", "4", listen, port.to_s],
    output: Process::Redirect::Close, error: File.new(log, "w"))
  begin
    20.times do
      break if pft_run("jexec", server, "/usr/bin/sockstat", "-4l").includes?("#{listen}:#{port}")
      sleep 0.1.seconds
    end
    Process.run("/usr/sbin/jexec", [client, "/usr/bin/nc", "-nz", "-w", "2", address, port.to_s])
    listener.terminate rescue nil
    listener.wait
    File.read(log).match(/from ([0-9.]+)/).try(&.[1])
  ensure
    File.delete?(log)
  end
end

private def with_pft_network(&)
  created = [] of String
  forwarding = pft_run("sysctl", "-n", "net.inet.ip.forwarding")
  inner = "crpftin#{Process.pid}"
  outer = "crpftout#{Process.pid}"
  bridge_side = pft_run("ifconfig", "epair", "create", "up")
  created << bridge_side
  uplink = pft_run("ifconfig", "epair", "create", "up")
  created << uplink
  pft_run("sysctl", "net.inet.ip.forwarding=1")
  pft_run("ifconfig", bridge_side, "inet", "10.66.0.1/24")
  pft_run("ifconfig", uplink, "inet", "192.0.2.1/24")
  {inner => {bridge_side, "10.66.0.2/24", "10.66.0.1"}, outer => {uplink, "192.0.2.10/28", "192.0.2.1"}}.each do |name, (host_side, address, gateway)|
    pft_run("jail", "-c", "name=#{name}", "path=/", "persist", "vnet")
    created << name
    jail_side = "#{host_side.rchop}b"
    pft_run("ifconfig", jail_side, "vnet", name)
    pft_run("jexec", name, "/sbin/ifconfig", jail_side, "inet", address, "up")
    pft_run("jexec", name, "/sbin/route", "add", "default", gateway)
  end
  yield uplink, bridge_side, inner, outer
ensure
  created.try &.reverse_each do |name|
    name.starts_with?("epair") ? pft_run("ifconfig", name, "destroy") : pft_run("jail", "-r", name)
  rescue
  end
  pft_run("sysctl", "net.inet.ip.forwarding=#{forwarding}") if forwarding
end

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
      with_pft_network do |uplink, bridge, inner, outer|
        policy = PftSvc::Policy.new(anchor: anchor, uplink: uplink, bridge: bridge, network: "10.66.0.0/24",
          gateway: "10.66.0.1", nat_out: true, protect_network: true, ingress_ports: [8080..8081], max_ingress: 4,
          binat_externals: ["192.0.2.21"], max_binats: 1)
        server = PftSvc::Server.new(policy)
        FreeBSD::PF.load(policy.main_definition, anchor: "")
        FreeBSD::PF.enable
        # 192.0.2.21 is outside the outer jail's /28: it goes to its default gateway, the host.
        server.apply(none, [] of PftSvc::Guest, [PftSvc::Ingress.new("tcp", 8080, 8080, "10.66.0.2", [] of String)],
          [PftSvc::Binat.new("192.0.2.21", "10.66.0.2")])

        pft_peer(outer, inner, "10.66.0.2", "192.0.2.21", 8080).should eq("192.0.2.10")  # in: the external address reaches the jail
        pft_peer(outer, inner, "10.66.0.2", "192.0.2.21", 8081).should be_nil            # no ingress for this port
        pft_peer(inner, outer, "192.0.2.10", "192.0.2.10", 9090).should eq("192.0.2.21") # out: the jail is seen as it

        server.apply(none, [] of PftSvc::Guest,
          [PftSvc::Ingress.new("tcp", 8080, 8080, "10.66.0.2", ["198.51.100.0/24"])], [] of PftSvc::Binat)
        pft_peer(outer, inner, "10.66.0.2", "10.66.0.2", 8080).should be_nil            # not one of the sources
        pft_peer(inner, outer, "192.0.2.10", "192.0.2.10", 9090).should eq("192.0.2.1") # plain NAT again
      ensure
        FreeBSD::PF.flush(anchor) rescue nil
        FreeBSD::PF.flush("", main: true)
        FreeBSD::PF.disable unless was_running
      end
    end
  end
{% end %}
