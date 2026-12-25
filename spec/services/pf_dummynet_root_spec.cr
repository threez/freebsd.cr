require "../spec_helper"
require "../../src/freebsd/services/pf"
require "../../src/freebsd/jail/all"
require "../support/pf_traffic"

# Root-only (CI): a vnet jail on an epair with a one-to-one NAT address
# (`Binat` of the pf service) and dummynet pipes, on real TCP transfers between
# two jails (see PfTraffic). Whoever opens the connection, data into the jail
# has to take the download pipe and data out of it the upload pipe, and the
# jail has to keep its external address.
private alias PfdSvc = FreeBSD::Services::PF

private PFD_EXTERNAL = "192.0.2.21"
private PFD_JAIL     = "10.66.0.2"
private PFD_OUTSIDE  = "192.0.2.10"

# The four kinds of transfer: {into the jail?, result}.
private def pfd_transfers(inner : String, outer : String, size : Int32) : Array({Bool, PfTraffic::Transfer})
  [false, true].flat_map do |reply|
    from_outside = PfTraffic.transfer(outer, inner, PFD_JAIL, PFD_EXTERNAL, 8080, size, reply)
    from_jail = PfTraffic.transfer(inner, outer, PFD_OUTSIDE, PFD_OUTSIDE, 9090, size, reply)
    from_outside.peer.should eq(PFD_OUTSIDE)
    from_jail.peer.should eq(PFD_EXTERNAL)
    {from_outside, from_jail}.each(&.bytes.should(eq(size)))
    [{!reply, from_outside}, {reply, from_jail}]
  end
end

# *down* and *up* are Mbit/s. The slow pipe is a quarter of the fast one, so
# data in the wrong pipe is outside the bounds on either side.
private def pfd_check(inner : String, outer : String, down : Int32, up : Int32) : Nil
  pfd_transfers(inner, outer, 1_000_000).each do |into_jail, transfer|
    rate = into_jail ? down : up
    transfer.mbit.should be <= rate * 1.1
    transfer.mbit.should be >= rate * 0.4
  end
end

{% if flag?(:freebsd) %}
  describe "a jail on an epair with 1:1 NAT and dummynet (root)" do
    it "shapes each direction in its own pipe and keeps the external address" do
      next unless LibC.getuid == 0
      FreeBSD::Kld.ensure_loaded("pf")
      FreeBSD::Kld.ensure_loaded("dummynet")
      pending!("the main rule set is not empty; not touching it") unless FreeBSD::PF.rules("").empty?
      was_running = FreeBSD::PF.running?
      name = "crpfd#{Process.pid}"
      PfTraffic.with_network do |uplink, bridge, inner, outer|
        policy = PfdSvc::Policy.new(anchor: name, uplink: uplink, bridge: bridge, network: "10.66.0.0/24",
          gateway: "10.66.0.1", nat_out: true, protect_network: true, ingress_ports: [8080..8080], max_ingress: 1,
          binat_externals: [PFD_EXTERNAL], max_binats: 1)
        # The service's main rule set, plus the call `Jail::Handle#throttle` needs.
        FreeBSD::PF.load(anchor: "") do
          nat_anchor name
          rdr_anchor name
          binat_anchor name
          pass quick: true, on: "lo0"
          anchor "throttle/*"
          anchor name
        end
        FreeBSD::PF.enable
        PfdSvc::Server.new(policy).apply([] of PfdSvc::Forward, [] of PfdSvc::Guest,
          [PfdSvc::Ingress.new("tcp", 8080, 8080, PFD_JAIL, [] of String)], [PfdSvc::Binat.new(PFD_EXTERNAL, PFD_JAIL)])
        jail = FreeBSD::Jail.find!(inner)

        # Pipes on the jail's epair, the slow one on either side.
        jail.throttle(download: 8_000_000, upload: 2_000_000)
        pfd_check(inner, outer, down: 8, up: 2)
        jail.throttle(download: 2_000_000, upload: 8_000_000)
        pfd_check(inner, outer, down: 2, up: 8)
        PfTraffic.peer(outer, inner, PFD_JAIL, PFD_EXTERNAL, 8081).should be_nil # still no ingress for it

        # The delay counts once each way.
        jail.throttle(delay: 50.milliseconds)
        ping = PfTraffic.run("jexec", inner, "/sbin/ping", "-nc3", PFD_OUTSIDE)
        ping.match!(/= ([0-9.]+)\//)[1].to_f.should be >= 80

        # Without the throttle it is fast again (and the NAT still there).
        jail.unthrottle
        pfd_transfers(inner, outer, 4_000_000).each(&.[1].mbit.should(be > 20))

        # Pipes on the uplink, the interface that also translates: packets
        # leave dummynet with the address they had to get.
        FreeBSD::Dummynet.configure_pipe(101, bandwidth: 8_000_000)
        FreeBSD::Dummynet.configure_pipe(102, bandwidth: 2_000_000)
        FreeBSD::PF.load(anchor: "throttle/uplink") do
          match :in, on: uplink, to: PFD_JAIL, dnpipe: {101, 102} # binat was applied already
          match :out, on: uplink, dnpipe: {102, 101}
        end
        pfd_check(inner, outer, down: 8, up: 2)
      ensure
        FreeBSD::Jail::Throttle.remove(inner) if inner
        FreeBSD::PF.flush("throttle/uplink") rescue nil
        {101, 102}.each { |number| FreeBSD::Dummynet.delete_pipe(number) rescue nil }
        FreeBSD::PF.flush(name) rescue nil
        FreeBSD::PF.flush("", main: true)
        FreeBSD::PF.disable unless was_running
      end
    end
  end
{% end %}
