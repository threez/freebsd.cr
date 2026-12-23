require "../spec_helper"
require "../privsep/spec_helper"
require "../../src/freebsd/services/switch"

# Branch-level specs of the switch service: policy edges, hostile owners and
# taps, and (root only, on FreeBSD) the interface paths against real bridges
# and taps. Everything the root examples create is destroyed again.
private alias SwpSvc = FreeBSD::Services::Switch
private alias SwpApi = FreeBSD::Services::Switch::Api

private def swp_policy(bridge : String = "crsp0", max_taps : Int32 = 2, address : String? = "10.98.0.1/24", tap : Regex = /\Atap\d+\z/) : SwpSvc::Policy
  SwpSvc::Policy.new(bridge: bridge, address: address, description_prefix: "cr-swp:",
    owner: /[a-z][a-z0-9-]{0,20}/, max_taps: max_taps,
    modules: %w[if_bridge if_tap], sysctls: {"net.link.tap.up_on_open" => 1}, tap: tap)
end

private def swp_client(server : SwpSvc::Server) : SwpApi::Client
  a, b = seqpacket_pair
  limits = FreeBSD::Privsep::Limits.new(error_budget: 1000, error_rate: 1000)
  FreeBSD::Privsep::Edge.new(b, peer: "main", local: "switch", limits: limits, dispatcher: server).start
  SwpApi::Client.new(FreeBSD::Privsep::Edge.new(a, peer: "switch", local: "main", limits: limits).start)
end

describe "FreeBSD::Services::Switch (paths)" do
  describe SwpSvc::Policy do
    it "refuses control characters in the description prefix and other bad values" do
      expect_raises(ArgumentError) { SwpSvc::Policy.new(bridge: "br", description_prefix: "a\nb") }
      expect_raises(ArgumentError) { SwpSvc::Policy.new(bridge: "br", description_prefix: "a\0b") }
      expect_raises(ArgumentError) { SwpSvc::Policy.new(bridge: "br", description_prefix: "a\tb") }
      expect_raises(ArgumentError) { SwpSvc::Policy.new(bridge: "b" * 16) }
      expect_raises(ArgumentError) { SwpSvc::Policy.new(bridge: "") }
      expect_raises(ArgumentError) { SwpSvc::Policy.new(bridge: "br", modules: ["a b"]) }
      expect_raises(ArgumentError) { SwpSvc::Policy.new(bridge: "br", modules: [""]) }
      expect_raises(ArgumentError) { SwpSvc::Policy.new(bridge: "br", sysctls: {"net.link;x" => 1}) }
      SwpSvc::Policy.new(bridge: "b" * 15, description_prefix: "ok: ").bridge.should eq("b" * 15)
      SwpSvc::Policy.new.bridge.should be_nil
    end

    it "matches owners and taps entirely, at the length edges" do
      policy = swp_policy
      policy.owner!("a" * 21).should eq("a" * 21) # the pattern allows 21
      expect_raises(SwpApi::Invalid) { policy.owner!("a" * 22) }
      expect_raises(SwpApi::Invalid) { policy.owner!("web\n") }
      expect_raises(SwpApi::Invalid) { policy.owner!("web\0") }
      expect_raises(SwpApi::Invalid) { policy.owner!("\nweb") }
      expect_raises(SwpApi::Invalid) { policy.owner!("web/../x") }
      expect_raises(SwpApi::Invalid) { policy.owner!("a" * 65) }
      broad = SwpSvc::Policy.new(bridge: "br", owner: /[a-z]+/)
      broad.owner!("a" * 64).size.should eq(64)
      expect_raises(SwpApi::Invalid) { broad.owner!("a" * 65) } # the service's own cap
      policy.tap!("tap0").should eq("tap0")
      policy.tap!("tap" + "1" * 12).should eq("tap" + "1" * 12) # 15 bytes
      expect_raises(SwpApi::Invalid) { policy.tap!("tap" + "1" * 13) }
      expect_raises(SwpApi::Invalid) { policy.tap!("tap1\n") }
      expect_raises(SwpApi::Invalid) { policy.tap!("tap1\0") }
      expect_raises(SwpApi::Invalid) { policy.tap!("") }
      expect_raises(SwpApi::Invalid) { policy.tap!("../tap1") }
    end
  end

  {% if flag?(:freebsd) %}
    describe "interfaces (root)" do
      it "prepares without an address and creates a missing bridge once" do
        next unless LibC.getuid == 0
        bridge = "crsp#{Random.rand(100_000)}"
        server = SwpSvc::Server.new(swp_policy(bridge, address: nil))
        begin
          server.prepare.should be_true
          FreeBSD::Net.interface(bridge).addresses.should be_empty
          server.prepare.should be_false
          server.bridge_up.should be_true
        ensure
          FreeBSD::Net.interface?(bridge).try(&.destroy)
        end
      end

      it "fails a tap request when the bridge does not exist, without a path or interface name in the error" do
        next unless LibC.getuid == 0
        server = SwpSvc::Server.new(swp_policy("crsp#{Random.rand(100_000)}"))
        with_trap_capture do |_traps|
          client = swp_client(server)
          ex = expect_raises(SwpApi::Failed) { client.tap("web", "") }
          ex.operation.should eq("tap")
          client.bridge_up.should be_false
        end
      end

      it "re-adds an owned tap that left the bridge, replaces a stale name and keeps taps of other owners untouched" do
        next unless LibC.getuid == 0
        bridge = "crsp#{Random.rand(100_000)}"
        server = SwpSvc::Server.new(swp_policy(bridge, max_taps: 3))
        created = [] of String
        begin
          server.prepare
          with_trap_capture do |_traps|
            client = swp_client(server)
            one = client.tap("web", "")
            created << one
            FreeBSD::Net.interface(bridge).remove_member(one)
            FreeBSD::Net.interface(bridge).members.should_not contain(one)
            client.tap("web", one).should eq(one) # still ours: put back on the bridge
            FreeBSD::Net.interface(bridge).members.should contain(one)
            # a name that does not exist: a new tap
            fresh = client.tap("web", "tap98765")
            created << fresh
            fresh.should_not eq("tap98765")
            # a tap with someone else's description is not ours to keep
            foreign = FreeBSD::Net.create(:tap) { description "other:web" }
            created << foreign.name
            other = client.tap("web", foreign.name)
            created << other
            other.should_not eq(foreign.name)
            FreeBSD::Net.exists?(foreign.name).should be_true
          end
        ensure
          created.each { |name| FreeBSD::Net.interface?(name).try(&.destroy) }
          FreeBSD::Net.interface?(bridge).try(&.destroy)
        end
      end

      it "destroys nothing it does not own: other kinds, undescribed taps, other owners" do
        next unless LibC.getuid == 0
        bridge = "crsp#{Random.rand(100_000)}"
        policy = swp_policy(bridge, tap: /[a-z]+[0-9]+/)
        server = SwpSvc::Server.new(policy)
        bare = nil
        begin
          server.prepare
          with_trap_capture do |_traps|
            client = swp_client(server)
            expect_raises(SwpApi::Denied) { client.destroy_tap("web", "lo0") }.reason.should eq("not owned")
            expect_raises(SwpApi::Denied) { client.destroy_tap("web", bridge) }.reason.should eq("not owned")
            FreeBSD::Net.exists?("lo0").should be_true
            FreeBSD::Net.exists?(bridge).should be_true
            bare = FreeBSD::Net.create(:tap)
            expect_raises(SwpApi::Denied) { client.destroy_tap("web", bare.not_nil!.name) }.reason.should eq("not owned")
            FreeBSD::Net.exists?(bare.not_nil!.name).should be_true
            expect_raises(SwpApi::Invalid) { client.destroy_tap("web", "lo0\n") }
            expect_raises(SwpApi::Invalid) { client.destroy_tap("web", "lo") }
          end
        ensure
          bare.try { |tap| FreeBSD::Net.interface?(tap.name).try(&.destroy) }
          FreeBSD::Net.interface?(bridge).try(&.destroy)
        end
      end

      it "undoes the tap it made when the bridge refuses it" do
        next unless LibC.getuid == 0
        # "lo0" is an interface, but not a bridge: adding a member fails
        policy = SwpSvc::Policy.new(bridge: "lo0", description_prefix: "cr-swp:", owner: /[a-z]+/, max_taps: 4)
        server = SwpSvc::Server.new(policy)
        before = FreeBSD::Net.interfaces.map(&.name)
        with_trap_capture do |_traps|
          client = swp_client(server)
          expect_raises(SwpApi::Failed) { client.tap("web", "") }.operation.should eq("tap")
        end
        FreeBSD::Net.interfaces.map(&.name).sort!.should eq(before.sort)
      end

      it "never creates more taps than the limit under concurrent requests" do
        next unless LibC.getuid == 0
        bridge = "crsp#{Random.rand(100_000)}"
        server = SwpSvc::Server.new(swp_policy(bridge, max_taps: 2))
        made = [] of String
        refused = 0
        begin
          server.prepare
          with_trap_capture do |_traps|
            results = Channel(String | Exception).new
            6.times do
              client = swp_client(server)
              spawn do
                results.send(client.tap("web", ""))
              rescue ex
                results.send(ex)
              end
            end
            6.times do
              case result = results.receive
              in String    then made << result
              in Exception then refused += 1 if result.is_a?(SwpApi::LimitExceeded)
              end
            end
          end
          made.size.should eq(2)
          refused.should eq(4)
        ensure
          made.each { |name| FreeBSD::Net.interface?(name).try(&.destroy) }
          FreeBSD::Net.interface?(bridge).try(&.destroy)
        end
      end
    end
  {% end %}
end
