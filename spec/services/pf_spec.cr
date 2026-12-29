require "../spec_helper"
require "../privsep/spec_helper"
require "../../src/freebsd/services/pf"

private alias PfSvc = FreeBSD::Services::PF
private alias PfApi = FreeBSD::Services::PF::Api

private def pf_policy(anchor : String = "crsvc") : PfSvc::Policy
  PfSvc::Policy.new(anchor: anchor, uplink: "em0", bridge: "vmswitch", network: "10.77.0.0/24", gateway: "10.77.0.1",
    max_forwards: 3, reserved_ports: {22 => "used by SSH", 53 => "used by DNS"},
    guest_ports: {"tcp" => [53], "udp" => [53, 67, 123]}, nat_out: true, icmp_to_host: true, isolate_host: true)
end

private def pf_client(policy : PfSvc::Policy) : PfApi::Client
  a, b = seqpacket_pair
  limits = FreeBSD::Privsep::Limits.new(error_budget: 1000, error_rate: 1000)
  FreeBSD::Privsep::Edge.new(b, peer: "main", local: "pf", limits: limits, dispatcher: PfSvc::Server.new(policy)).start
  PfApi::Client.new(FreeBSD::Privsep::Edge.new(a, peer: "pf", local: "main", limits: limits).start)
end

private def guest_policy(**options) : PfSvc::Policy
  defaults = {anchor: "crsvc", uplink: "em0", bridge: "vmswitch", network: "10.77.0.0/24", gateway: "10.77.0.1",
              max_forwards: 3, max_guests: 2, guest_taps: /tap\d+/, nat_out: true, isolate_host: true,
              guest_ports: {"udp" => [67]}}
  PfSvc::Policy.new(**defaults.merge(options))
end

private def guest(tap : String, address : String)
  PfSvc::Guest.new(tap, address)
end

private def fwd(host_port : Int32, address : String = "10.77.0.5", port : Int32 = 80, proto : String = "tcp")
  PfSvc::Forward.new(proto, host_port, address, port)
end

private def ingress(proto : String = "tcp", first : Int32 = 443, last : Int32 = 443, address : String = "10.77.0.5",
                    sources : Array(String) = [] of String)
  PfSvc::Ingress.new(proto, first, last, address, sources)
end

private def binat(external : String = "192.0.2.10", address : String = "10.77.0.5")
  PfSvc::Binat.new(external, address)
end

private def jail_policy(**options) : PfSvc::Policy
  defaults = {anchor: "crsvc", uplink: "em0", bridge: "vmswitch", network: "10.77.0.0/24", gateway: "10.77.0.1",
              max_forwards: 3, nat_out: true, ingress_ports: [80..80, 443..443, 8000..8999], max_ingress: 3,
              binat_externals: ["192.0.2.10", "192.0.2.11"], max_binats: 2}
  PfSvc::Policy.new(**defaults.merge(options))
end

describe FreeBSD::Services::PF do
  describe PfSvc::Policy do
    it "validates the configuration" do
      expect_raises(ArgumentError) { PfSvc::Policy.new(anchor: "a b", uplink: "em0", bridge: "br", network: "10.0.0.0/24") }
      expect_raises(ArgumentError) { PfSvc::Policy.new(anchor: "a", uplink: "em0", bridge: "br", network: "10.0.0.1/24") } # host bits
      expect_raises(ArgumentError) { PfSvc::Policy.new(anchor: "a", uplink: "em0", bridge: "br", network: "10.0.0.0/24", gateway: "10.1.0.1") }
      expect_raises(ArgumentError) { PfSvc::Policy.new(anchor: "a", uplink: "em 0", bridge: "br", network: "10.0.0.0/24") }
      expect_raises(ArgumentError) { PfSvc::Policy.new(guest_ports: {"icmp" => [1]}) }
    end

    it "accepts good forwards and says what is wrong with bad ones" do
      policy = pf_policy
      policy.check!([fwd(8080), fwd(8080, proto: "udp"), fwd(2222, "10.77.0.254", 22)]).size.should eq(3)
      {
        {[fwd(8080), fwd(8080, "10.77.0.6")], "host port 8080/tcp is forwarded twice"},
        {[fwd(53)], "host port 53 is used by DNS"},
        {[fwd(22)], "host port 22 is used by SSH"},
        {[fwd(0)], "host port 0 is out of range (1..65535)"},
        {[fwd(70000)], "host port 70000 is out of range (1..65535)"},
        {[fwd(80, port: 0)], "port 0 is out of range (1..65535)"},
        {[fwd(80, proto: "sctp")], "protocol must be tcp or udp"},
        {[fwd(80, "10.77.1.5")], "address is outside the guest network 10.77.0.0/24"},
        {[fwd(80, "10.77.0.0")], "address is the network address"},
        {[fwd(80, "10.77.0.255")], "address is the broadcast address"},
        {[fwd(80, "10.77.0.1")], "address is the gateway"},
        {[fwd(80, "10.77.0.5; pass all")], "address is not an IPv4 address"},
        {[fwd(80, "010.77.0.5")], "address is not an IPv4 address"},
        {[fwd(80, "::1")], "address is not an IPv4 address"},
      }.each do |forwards, reason|
        expect_raises(PfApi::Invalid) { policy.check!(forwards) }.reason.should eq(reason)
      end
      expect_raises(PfApi::LimitExceeded) { policy.check!([fwd(1), fwd(2), fwd(3), fwd(4)]) }.limit.should eq("forwards")
    end

    it "builds the anchor from the fixed rules and one rdr per forward" do
      policy = pf_policy
      text = policy.definition([fwd(2222, "10.77.0.5", 22), fwd(45353, "10.77.0.6", 53, "udp")]).to_s
      text.should contain("nat on em0 inet from 10.77.0.0/24 to any -> (em0)")
      text.should contain("rdr on em0 inet proto tcp from any to (em0) port = 2222 -> 10.77.0.5 port 22")
      text.should contain("rdr on em0 inet proto udp from any to (em0) port = 45353 -> 10.77.0.6 port 53")
      text.should contain("block drop in quick on vmswitch from any to (vmswitch)")
      text.should contain("block drop in quick on vmswitch from any to (em0)")
      policy.main_conf_text.should eq("set skip on lo0\nset reassemble yes\nnat-anchor \"crsvc\"\nrdr-anchor \"crsvc\"\nbinat-anchor \"crsvc\"\nanchor \"throttle/*\"\nanchor \"crsvc\"\n")
    end
  end

  describe "guests" do
    it "checks taps and addresses" do
      policy = guest_policy
      policy.check_guests!([guest("tap1", "10.77.0.5"), guest("tap2", "10.77.0.6")]).size.should eq(2)
      {
        {[guest("em0", "10.77.0.5")], "tap is not an accepted tap name"},
        {[guest("tap1 x", "10.77.0.5")], "tap is not an accepted tap name"},
        {[guest("tap1", "10.77.1.5")], "address is outside the guest network 10.77.0.0/24"},
        {[guest("tap1", "10.77.0.1")], "address is the gateway"},
        {[guest("tap1", "10.77.0.255")], "address is the broadcast address"},
        {[guest("tap1", "10.77.0.5; pass all")], "address is not an IPv4 address"},
        {[guest("tap1", "10.77.0.5"), guest("tap1", "10.77.0.6")], "tap tap1 is listed twice"},
        {[guest("tap1", "10.77.0.5"), guest("tap2", "10.77.0.5")], "address 10.77.0.5 is listed twice"},
      }.each do |guests, reason|
        expect_raises(PfApi::Invalid) { policy.check_guests!(guests) }.reason.should eq(reason)
      end
      expect_raises(PfApi::LimitExceeded) { policy.check_guests!((1..3).map { |i| guest("tap#{i}", "10.77.0.#{i + 4}") }) }.limit.should eq("guests")
      expect_raises(PfApi::Denied) { pf_policy.check_guests!([guest("tap1", "10.77.0.5")]) }.reason.should eq("guest filters are off")
      pf_policy.check_guests!([] of PfSvc::Guest).should be_empty
      expect_raises(ArgumentError) { guest_policy(max_guests: -1) }
    end

    it "writes the per-tap rules before the bridge rules, with if-bound states" do
      text = guest_policy.definition([fwd(8080)], [guest("tap3", "10.77.0.12")]).to_s
      lines = text.lines
      lines.should contain("pass in quick on tap3 inet proto udp from 0.0.0.0 port = bootpc to 255.255.255.255 port = bootps no state")
      lines.should contain("block drop in quick on tap3 inet from ! 10.77.0.12 to any")
      lines.should contain("block drop in quick on tap3 inet6 all")
      lines.should contain("pass in quick on tap3 all no state")
      text.should contain("keep state (if-bound)")
      text.should_not contain("block drop in quick on tap all")
      first_bridge = lines.index!(&.includes?("on vmswitch"))
      lines.index!("pass in quick on tap3 all no state").should be < first_bridge
    end

    it "isolates a guest from the network and the host, except DNS on the gateway" do
      plain = guest_policy.definition([] of PfSvc::Forward, [guest("tap3", "10.77.0.12"), guest("tap4", "10.77.0.13")]).to_s
      mixed = guest_policy.definition([] of PfSvc::Forward, [guest("tap3", "10.77.0.12"), PfSvc::Guest.new("tap4", "10.77.0.13", true)]).to_s
      lines = mixed.lines
      dns = lines.index!("pass in quick on tap4 inet proto udp from any to 10.77.0.1 port = domain no state")
      lines.should contain("pass in quick on tap4 inet proto tcp from any to 10.77.0.1 port = domain no state")
      network = lines.index!("block drop in quick on tap4 inet from any to 10.77.0.0/24")
      own = lines.index!("block drop in quick on tap4 inet from any to (self)")
      final = lines.index!("pass in quick on tap4 all no state")
      lines.should contain("block drop in quick on tap4 inet6 all")
      dns.should be < network
      network.should be < final
      own.should be < final
      lines.select(&.includes?("on tap3")).should eq(plain.lines.select(&.includes?("on tap3")))
      lines.reject(&.includes?("tap4")).should eq(plain.lines.reject(&.includes?("tap4")))
    end

    it "carries the isolated flag" do
      PfSvc::Guest.new("tap1", "10.77.0.5").isolated.should be_false
      PfSvc::Guest.new("tap1", "10.77.0.5", true).isolated.should be_true
    end

    it "can leave IPv6 alone and fail closed on other taps" do
      text = guest_policy(block_ipv6: false, fail_closed: true).definition([] of PfSvc::Forward, [guest("tap3", "10.77.0.12")]).to_s
      text.should_not contain("inet6")
      lines = text.lines
      lines.index!("block drop in quick on tap all").should be > lines.index!("pass in quick on tap3 all no state")
    end

    it "keeps the old rules without guest taps" do
      text = pf_policy.definition([fwd(8080)]).to_s
      text.should_not contain("if-bound")
      text.should_not contain("on tap")
    end
  end

  describe "uplink and host protection" do
    it "keeps the old rules unless asked" do
      text = guest_policy.definition([fwd(8080)]).to_s
      text.should_not contain("rdr pass")
      text.should_not contain("(self)")
      text.should_not contain("224.0.0.0/4")
      text.should_not contain("on em0 inet from any to 10.77.0.0/24")
    end

    it "blocks the uplink towards the guest network and lets the forwards pass" do
      lines = guest_policy(protect_network: true).definition([fwd(8080)]).to_s.lines
      rdr = lines.index!(&.starts_with?("rdr pass on em0"))
      block = lines.index!("block drop in quick on em0 inet from any to 10.77.0.0/24")
      rdr.should be < block
      lines.count(&.starts_with?("rdr ")).should eq(1)
    end

    it "blocks every address of the host with isolate_self" do
      text = guest_policy(isolate_self: true).definition([] of PfSvc::Forward).to_s
      text.should contain("block drop in quick on vmswitch from any to (self)")
      text.should_not contain("to (vmswitch)\n")
      lines = text.lines
      lines.index!(&.includes?("port = bootps keep state")).should be < lines.index!("block drop in quick on vmswitch from any to (self)")
      guest_policy(isolate_self: true, isolate_host: false).definition([] of PfSvc::Forward).to_s.should_not contain("(self)")
    end

    it "drops broadcast and multicast from guests except DHCP requests" do
      lines = guest_policy(drop_broadcast: true).definition([] of PfSvc::Forward).to_s.lines
      dhcp = lines.index!(&.includes?("on vmswitch inet proto udp from 0.0.0.0 port = bootpc to 255.255.255.255 port = bootps no state"))
      block = lines.index!(&.includes?("224.0.0.0/4"))
      dhcp.should be < block
      lines.any?(&.includes?("block drop in quick on vmswitch inet6 from any to ff00::/8")).should be_true
      guest_policy.broadcast_address.should eq("10.77.0.255")
    end
  end

  describe "jail rules" do
    it "are off unless the policy lists ports and external addresses" do
      expect_raises(PfApi::Denied) { pf_policy.check_jail_rules!([ingress], [] of PfSvc::Binat) }.reason.should eq("ingress rules are off")
      expect_raises(PfApi::Denied) { pf_policy.check_jail_rules!([] of PfSvc::Ingress, [binat]) }.reason.should eq("binats are off")
      pf_policy.check_jail_rules!([] of PfSvc::Ingress, [] of PfSvc::Binat)
      expect_raises(ArgumentError) { jail_policy(ingress_ports: [0..10]) }
      expect_raises(ArgumentError) { jail_policy(ingress_ports: [1...10]) }
      expect_raises(ArgumentError) { jail_policy(binat_externals: ["nope"]) }
      expect_raises(ArgumentError) { jail_policy(max_ingress: -1) }
    end

    it "checks ingress against the allowed ranges, the network and the sources" do
      policy = jail_policy
      policy.check_jail_rules!([ingress, ingress("udp", 8100, 8200, "10.77.0.6", ["198.51.100.0/24", "203.0.113.7"])], [] of PfSvc::Binat)
      {ingress("icmp")                       => "protocol must be tcp or udp",
       ingress(first: 0, last: 5)            => "port range 0-5 is invalid",
       ingress(first: 90, last: 80)          => "port range 90-80 is invalid",
       ingress(first: 442, last: 443)        => "ports 442-443 are not allowed",
       ingress(first: 22, last: 22)          => "ports 22-22 are not allowed",
       ingress(first: 8000, last: 9000)      => "ports 8000-9000 are not allowed",
       ingress(address: "10.78.0.5")         => "address is outside the guest network 10.77.0.0/24",
       ingress(address: "10.77.0.1")         => "address is the gateway",
       ingress(address: "10.77.0.255")       => "address is the broadcast address",
       ingress(sources: ["10.0.0.0/33"])     => "source is not an IPv4 address or network",
       ingress(sources: ["10.0.0.1/24"])     => "source is not an IPv4 address or network",
       ingress(sources: ["any"])             => "source is not an IPv4 address or network",
       ingress(sources: ["1.2.3.4; reboot"]) => "source is not an IPv4 address or network"}.each do |rule, reason|
        expect_raises(PfApi::Invalid) { policy.check_jail_rules!([rule], [] of PfSvc::Binat) }.reason.should eq(reason)
      end
      expect_raises(PfApi::Invalid) { policy.check_jail_rules!([ingress, ingress], [] of PfSvc::Binat) }
      expect_raises(PfApi::LimitExceeded) { policy.check_jail_rules!([ingress(first: 80, last: 80), ingress, ingress(first: 8001, last: 8001), ingress(first: 8002, last: 8002)], [] of PfSvc::Binat) }.limit.should eq("ingress")
      expect_raises(PfApi::LimitExceeded) { policy.check_jail_rules!([ingress(sources: ["10.0.0.1"] * 17)], [] of PfSvc::Binat) }.limit.should eq("sources")
      PfSvc::Policy.source?("0.0.0.0/0").should be_true
    end

    it "checks binats against the list, the network and duplicates" do
      policy = jail_policy
      policy.check_jail_rules!([] of PfSvc::Ingress, [binat, binat("192.0.2.11", "10.77.0.6")])
      expect_raises(PfApi::Invalid) { policy.check_jail_rules!([] of PfSvc::Ingress, [binat("192.0.2.99")]) }.reason.should eq("external address is not allowed")
      expect_raises(PfApi::Invalid) { policy.check_jail_rules!([] of PfSvc::Ingress, [binat(address: "10.77.0.1")]) }.reason.should eq("address is the gateway")
      expect_raises(PfApi::Invalid) { policy.check_jail_rules!([] of PfSvc::Ingress, [binat, binat(address: "10.77.0.6")]) }.reason.should eq("external 192.0.2.10 is listed twice")
      expect_raises(PfApi::Invalid) { policy.check_jail_rules!([] of PfSvc::Ingress, [binat, binat("192.0.2.11")]) }.reason.should eq("address 10.77.0.5 is listed twice")
      expect_raises(PfApi::LimitExceeded) { policy.check_jail_rules!([] of PfSvc::Ingress, [binat, binat("192.0.2.11", "10.77.0.6"), binat("192.0.2.12", "10.77.0.7")]) }
    end

    it "writes the passes and mappings before the uplink block" do
      rules = [ingress, ingress("udp", 8100, 8200, "10.77.0.6", ["198.51.100.0/24", "203.0.113.7"])]
      text = jail_policy(protect_network: true).definition([fwd(8080)], [] of PfSvc::Guest, rules, [binat]).to_s
      lines = text.lines
      lines.should contain("binat on em0 inet from 10.77.0.5 to any -> 192.0.2.10")
      lines.should contain("pass in quick on em0 inet proto tcp from any to 10.77.0.5 port = https flags S/SA keep state")
      udp = lines.select(&.includes?("proto udp")).join("\n")
      udp.should contain("port 8100:8200")
      udp.should contain("198.51.100.0/24")
      udp.should contain("203.0.113.7")
      block = lines.index!("block drop in quick on em0 inet from any to 10.77.0.0/24")
      lines.index!(&.starts_with?("pass in quick on em0 inet proto tcp")).should be < block
      lines.index!(&.starts_with?("binat ")).should be < lines.index!(&.starts_with?("pass in quick on em0"))
      jail_policy.definition([] of PfSvc::Forward).to_s.should_not contain("binat")
    end

    it_on_capsicum "are refused at the edge before pf is touched" do
      with_trap_capture do |_traps|
        client = pf_client(jail_policy)
        expect_raises(PfApi::Invalid) { client.apply([] of PfSvc::Forward, [] of PfSvc::Guest, [ingress(first: 22, last: 22)], [] of PfSvc::Binat) }
        expect_raises(PfApi::Invalid) { client.apply([fwd(53, "10.77.0.1")], [] of PfSvc::Guest, [] of PfSvc::Ingress, [] of PfSvc::Binat) }
        expect_raises(PfApi::Denied) { pf_client(PfSvc::Policy.new).apply([] of PfSvc::Forward, [] of PfSvc::Guest, [] of PfSvc::Ingress, [] of PfSvc::Binat) }.reason.should eq("unconfigured")
      end
    end
  end

  it_on_capsicum "refuses bad guests at the edge" do
    with_trap_capture do |_traps|
      client = pf_client(guest_policy)
      expect_raises(PfApi::Invalid) { client.rules([] of PfSvc::Forward, [guest("em0", "10.77.0.5")]) }.reason.should eq("tap is not an accepted tap name")
      expect_raises(PfApi::Denied) { pf_client(pf_policy).rules([] of PfSvc::Forward, [guest("tap1", "10.77.0.5")]) }.reason.should eq("guest filters are off")
      expect_raises(PfApi::Denied) { pf_client(PfSvc::Policy.new).rules([] of PfSvc::Forward, [] of PfSvc::Guest) }.reason.should eq("unconfigured")
    end
  end

  it_on_capsicum "denies everything when nothing is configured" do
    with_trap_capture do |_traps|
      client = pf_client(PfSvc::Policy.new)
      expect_raises(PfApi::Denied) { client.prepare }.reason.should eq("unconfigured")
      expect_raises(PfApi::Denied) { client.forwards([] of PfSvc::Forward) }.reason.should eq("unconfigured")
    end
  end

  it_on_capsicum "refuses a forward that breaks the policy before pf is touched" do
    with_trap_capture do |_traps|
      client = pf_client(pf_policy)
      expect_raises(PfApi::Invalid) { client.forwards([fwd(53)]) }.reason.should eq("host port 53 is used by DNS")
      expect_raises(PfApi::LimitExceeded) { client.forwards([fwd(1), fwd(2), fwd(3), fwd(4)]) }
    end
  end

  {% if flag?(:freebsd) %}
    it "loads the per-tap rules with the forwards" do
      next unless LibC.getuid == 0
      FreeBSD::Kld.ensure_loaded("pf")
      next unless FreeBSD::PF.available?
      anchor = "crsvc#{Random.rand(100_000)}"
      with_trap_capture do |_traps|
        client = pf_client(guest_policy(anchor: anchor, fail_closed: true))
        begin
          client.rules([fwd(8080)], [guest("tap3", "10.77.0.12"), guest("tap4", "10.77.0.13")])
          rules = FreeBSD::PF.rules(anchor).map(&.to_s)
          rules.count(&.includes?("on tap3")).should eq(4)
          rules.count(&.includes?("on tap4")).should eq(4)
          rules.should contain("block drop in quick on tap3 inet from ! 10.77.0.12 to any")
          rules.any?(&.includes?("(if-bound)")).should be_true
          client.rules([] of PfSvc::Forward, [guest("tap3", "10.77.0.14")])
          rules = FreeBSD::PF.rules(anchor).map(&.to_s)
          rules.any?(&.includes?("on tap4")).should be_false
          rules.should contain("block drop in quick on tap3 inet from ! 10.77.0.14 to any")
        ensure
          FreeBSD::PF.flush(anchor, tables: true) rescue nil
        end
      end
    end

    it "loads ingress passes and binats into the kernel" do
      next unless LibC.getuid == 0
      FreeBSD::Kld.ensure_loaded("pf")
      next unless FreeBSD::PF.available?
      anchor = "crsvc#{Random.rand(100_000)}"
      with_trap_capture do |_traps|
        client = pf_client(jail_policy(anchor: anchor, protect_network: true))
        begin
          client.apply([fwd(8080)], [] of PfSvc::Guest, [ingress, ingress("udp", 8100, 8200, "10.77.0.6", ["198.51.100.0/24"])], [binat])
          rules = FreeBSD::PF.rules(anchor).map(&.to_s)
          rules.any? { |rule| rule.starts_with?("binat on em0") && rule.includes?("192.0.2.10") }.should be_true
          rules.any? { |rule| rule.includes?("pass in quick on em0") && rule.includes?("10.77.0.5") }.should be_true
          rules.any? { |rule| rule.includes?("198.51.100.0/24") && rule.includes?("8100:8200") }.should be_true
          client.apply([] of PfSvc::Forward, [] of PfSvc::Guest, [] of PfSvc::Ingress, [] of PfSvc::Binat)
          rules = FreeBSD::PF.rules(anchor).map(&.to_s)
          rules.none? { |rule| rule.starts_with?("binat") || rule.includes?("10.77.0.5") }.should be_true
        ensure
          FreeBSD::PF.flush(anchor, tables: true) rescue nil
        end
      end
    end

    it "loads the uplink and host protection rules into the kernel" do
      next unless LibC.getuid == 0
      FreeBSD::Kld.ensure_loaded("pf")
      next unless FreeBSD::PF.available?
      anchor = "crsvc#{Random.rand(100_000)}"
      with_trap_capture do |_traps|
        client = pf_client(guest_policy(anchor: anchor, protect_network: true, isolate_self: true, drop_broadcast: true))
        begin
          client.rules([fwd(8080)], [guest("tap3", "10.77.0.12")])
          rules = FreeBSD::PF.rules(anchor).map(&.to_s)
          rules.any?(&.includes?("to (self)")).should be_true
          rules.any?(&.includes?("224.0.0.0/4")).should be_true
          rules.any? { |rule| rule.includes?("on em0") && rule.includes?("10.77.0.0/24") }.should be_true
          rules.any?(&.starts_with?("rdr pass on em0")).should be_true
        ensure
          FreeBSD::PF.flush(anchor, tables: true) rescue nil
        end
      end
    end

    it "loads the anchor atomically and replaces it on the next call" do
      next unless LibC.getuid == 0
      FreeBSD::Kld.ensure_loaded("pf")
      next unless FreeBSD::PF.available?
      anchor = "crsvc#{Random.rand(100_000)}"
      with_trap_capture do |_traps|
        client = pf_client(pf_policy(anchor))
        begin
          client.forwards([fwd(2222, "10.77.0.5", 22), fwd(8080)])
          rdr = FreeBSD::PF.rules(anchor).select { |rule| rule.to_s.starts_with?("rdr ") }
          rdr.size.should eq(2)
          FreeBSD::PF.anchor_called?(anchor).should be_false # nobody calls it yet
          client.forwards([fwd(9090)])
          FreeBSD::PF.rules(anchor).select { |rule| rule.to_s.starts_with?("rdr ") }.size.should eq(1)
          client.forwards([] of PfSvc::Forward)
          FreeBSD::PF.rules(anchor).none? { |rule| rule.to_s.starts_with?("rdr ") }.should be_true
        ensure
          FreeBSD::PF.flush(anchor, tables: true) rescue nil
        end
      end
    end
  {% end %}
end
