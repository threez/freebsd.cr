require "../spec_helper"
require "../privsep/spec_helper"
require "../../src/freebsd/services/switch"

private alias SwSvc = FreeBSD::Services::Switch
private alias SwApi = FreeBSD::Services::Switch::Api

private def switch_client(policy : SwSvc::Policy) : SwApi::Client
  a, b = seqpacket_pair
  limits = FreeBSD::Privsep::Limits.new(error_budget: 1000, error_rate: 1000)
  FreeBSD::Privsep::Edge.new(b, peer: "main", local: "switch", limits: limits, dispatcher: SwSvc::Server.new(policy)).start
  SwApi::Client.new(FreeBSD::Privsep::Edge.new(a, peer: "switch", local: "main", limits: limits).start)
end

private def switch_policy(bridge : String = "crsw0", max_taps : Int32 = 2) : SwSvc::Policy
  SwSvc::Policy.new(bridge: bridge, address: "10.99.0.1/24", description_prefix: "cr-test:",
    owner: /[a-z][a-z0-9-]{0,20}/, max_taps: max_taps,
    modules: %w[if_bridge if_tap], sysctls: {"net.link.tap.up_on_open" => 1})
end

describe FreeBSD::Services::Switch do
  describe SwSvc::Policy do
    it "validates the configuration" do
      expect_raises(ArgumentError) { SwSvc::Policy.new(bridge: "bad name") }
      expect_raises(ArgumentError) { SwSvc::Policy.new(bridge: "br", max_taps: -1) }
      expect_raises(ArgumentError) { SwSvc::Policy.new(bridge: "br", modules: ["a;b"]) }
      expect_raises(ArgumentError) { SwSvc::Policy.new(bridge: "br", sysctls: {"a b" => 1}) }
    end

    it "matches owner and tap names entirely and tags with the prefix" do
      policy = switch_policy
      policy.owner!("web-1").should eq("web-1")
      expect_raises(SwApi::Invalid) { policy.owner!("Web") }
      expect_raises(SwApi::Invalid) { policy.owner!("web 1") }
      expect_raises(SwApi::Invalid) { policy.owner!("") }
      expect_raises(SwApi::Invalid) { policy.owner!("a" * 22) }
      policy.tap!("tap12").should eq("tap12")
      expect_raises(SwApi::Invalid) { policy.tap!("tap") }
      expect_raises(SwApi::Invalid) { policy.tap!("em0") }
      expect_raises(SwApi::Invalid) { policy.tap!("tap1 x") }
      policy.description("web-1").should eq("cr-test:web-1")
    end
  end

  it_on_capsicum "denies everything without a bridge" do
    with_trap_capture do |_traps|
      client = switch_client(SwSvc::Policy.new)
      expect_raises(SwApi::Denied) { client.prepare }.reason.should eq("unconfigured")
      expect_raises(SwApi::Denied) { client.tap("a", "") }.reason.should eq("unconfigured")
      expect_raises(SwApi::Denied) { client.destroy_tap("a", "tap0") }.reason.should eq("unconfigured")
      expect_raises(SwApi::Denied) { client.bridge_up }.reason.should eq("unconfigured")
    end
  end

  it_on_capsicum "refuses malformed owners and taps before touching an interface" do
    with_trap_capture do |_traps|
      client = switch_client(switch_policy)
      expect_raises(SwApi::Invalid) { client.tap("Bad Owner", "") }.reason.should eq("owner")
      expect_raises(SwApi::Invalid) { client.tap("web", "em0") }.reason.should eq("tap")
      expect_raises(SwApi::Invalid) { client.destroy_tap("web", "em0") }.reason.should eq("tap")
      expect_raises(SwApi::Invalid) { client.destroy_tap("../x", "tap0") }.reason.should eq("owner")
    end
  end

  {% if flag?(:freebsd) %}
    it "creates the bridge, owns taps by description and destroys only its own" do
      next unless LibC.getuid == 0
      bridge = "crsw#{Random.rand(100_000)}"
      with_trap_capture do |_traps|
        client = switch_client(switch_policy(bridge))
        begin
          client.bridge_up.should be_false
          client.prepare.should be_true
          client.prepare.should be_false
          client.bridge_up.should be_true
          FreeBSD::Net.interface(bridge).addresses.map(&.to_s).should contain("10.99.0.1/24")

          one = client.tap("web", "")
          FreeBSD::Net.interface(one).description.should eq("cr-test:web")
          FreeBSD::Net.interface(bridge).members.should contain(one)
          client.tap("web", one).should eq(one) # still ours: kept

          other = client.tap("db", one) # not db's tap: a new one
          other.should_not eq(one)
          expect_raises(SwApi::LimitExceeded) { client.tap("cache", "") }

          expect_raises(SwApi::Denied) { client.destroy_tap("web", other) }.reason.should eq("not owned")
          client.destroy_tap("db", other)
          FreeBSD::Net.exists?(other).should be_false
          client.destroy_tap("db", other) # gone: no error
          client.destroy_tap("web", one)
        ensure
          FreeBSD::Net.interfaces.each do |iface|
            iface.destroy if iface.kind == "tap" && iface.description.to_s.starts_with?("cr-test:")
          end
          FreeBSD::Net.interface?(bridge).try(&.destroy)
        end
      end
    end
  {% end %}
end
