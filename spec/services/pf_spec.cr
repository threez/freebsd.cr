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

private def fwd(host_port : Int32, address : String = "10.77.0.5", port : Int32 = 80, proto : String = "tcp")
  PfSvc::Forward.new(proto, host_port, address, port)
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
      policy.main_conf_text.should eq("set skip on lo0\nset reassemble yes\nnat-anchor \"crsvc\"\nrdr-anchor \"crsvc\"\nanchor \"crsvc\"\n")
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
