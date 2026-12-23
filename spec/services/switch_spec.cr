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

{% if flag?(:freebsd) %}
  # One Ethernet frame with source *mac* sent into the bridge through *tap*:
  # the bridge learns the address on that port.
  private def teach_bridge(tap : String, mac : String) : Nil
    src = mac.split(':').map(&.to_u8(16))
    frame = Bytes.new(60)
    6.times { |i| frame[i] = 0xff_u8 }
    src.each_with_index { |byte, i| frame[6 + i] = byte }
    frame[12] = 0x88_u8
    frame[13] = 0xb5_u8
    File.open("/dev/#{tap}", "r+") { |io| io.write(frame) }
  end
{% end %}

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

  describe "private ports" do
    it "accepts only unicast MACs of the pattern, normalised to lower case" do
      policy = SwSvc::Policy.new(bridge: "br", address: "10.77.0.1/24", private_ports: true)
      policy.mac!("02:AA:00:00:00:01").should eq("02:aa:00:00:00:01")
      ["03:00:00:00:00:01", "00:00:00:00:00:00", "02:00:00:00:00", "02-00-00-00-00-01", "02:00:00:00:00:0g",
       "02:00:00:00:00:01\n", "58:9c:fc:00:00:01", ""].each do |bad|
        expect_raises(SwApi::Invalid) { policy.mac!(bad) }.reason.should eq("mac")
      end
      wide = SwSvc::Policy.new(bridge: "br", mac: /58:9c:fc(:[0-9a-f]{2}){3}/)
      wide.mac!("58:9C:FC:01:02:03").should eq("58:9c:fc:01:02:03")
      expect_raises(SwApi::Invalid) { wide.mac!("02:00:00:00:00:01") }
      expect_raises(SwApi::Invalid) { wide.mac!("01:00:5e:00:00:01") } # multicast
    end

    it "accepts only addresses inside the bridge network that are not special" do
      policy = SwSvc::Policy.new(bridge: "br", address: "10.77.0.1/24", private_ports: true)
      policy.address!("10.77.0.5").should eq("10.77.0.5")
      ["10.77.0.0", "10.77.0.255", "10.77.0.1", "10.77.1.5", "10.77.0.05", "10.77.0.5 ", "10.77.0.5/32",
       "::1", "10.77.0.256", "", "10.77.0"].each do |bad|
        expect_raises(SwApi::Invalid) { policy.address!(bad) }.reason.should eq("address")
      end
      expect_raises(SwApi::Invalid) { SwSvc::Policy.new(bridge: "br").address!("10.77.0.5") } # no network known
    end
  end

  describe "epair and eiface names" do
    it "validates the patterns and the limits" do
      policy = SwSvc::Policy.new(bridge: "br", ng_bridge: "ngbr", max_epairs: 1, max_eifaces: 1)
      policy.epair!("epair12a").should eq("epair12a")
      ["epair12b", "epair12", "tap0", "epair12a ", "epair1234567890a"].each { |bad| expect_raises(SwApi::Invalid) { policy.epair!(bad) }.reason.should eq("epair") }
      policy.eiface!("ngeth3").should eq("ngeth3")
      ["ngeth", "em0", "ngeth3 "].each { |bad| expect_raises(SwApi::Invalid) { policy.eiface!(bad) }.reason.should eq("eiface") }
      expect_raises(ArgumentError) { SwSvc::Policy.new(bridge: "br", max_epairs: -1) }
      expect_raises(ArgumentError) { SwSvc::Policy.new(bridge: "br", max_eifaces: -1) }
      expect_raises(ArgumentError) { SwSvc::Policy.new(bridge: "br", ng_bridge: "bad name") }
      expect_raises(SwApi::Denied) { SwSvc::Policy.new(bridge: "br").ng_bridge! }
    end
  end

  it_on_capsicum "refuses epair and eiface requests before touching an interface" do
    with_trap_capture do |_traps|
      client = switch_client(SwSvc::Policy.new(bridge: "crsw0", owner: /[a-z]+/, max_epairs: 1, max_eifaces: 1))
      expect_raises(SwApi::Invalid) { client.epair("Bad", "") }.reason.should eq("owner")
      expect_raises(SwApi::Invalid) { client.epair("web", "tap0") }.reason.should eq("epair")
      expect_raises(SwApi::Invalid) { client.destroy_epair("web", "epair0b") }.reason.should eq("epair")
      expect_raises(SwApi::Denied) { client.eiface("web", "") }.reason.should eq("unconfigured") # no ng_bridge
      expect_raises(SwApi::Denied) { client.destroy_eiface("web", "ngeth0") }.reason.should eq("unconfigured")
      with_ng = switch_client(SwSvc::Policy.new(bridge: "crsw0", ng_bridge: "crng0", owner: /[a-z]+/, max_eifaces: 1))
      expect_raises(SwApi::Invalid) { with_ng.eiface("web", "em0") }.reason.should eq("eiface")
    end
  end

  it_on_capsicum "refuses bind_tap when private ports are off or arguments are bad" do
    with_trap_capture do |_traps|
      client = switch_client(switch_policy)
      expect_raises(SwApi::Denied) { client.bind_tap("web", "tap0", "02:00:00:00:00:01", "10.99.0.5") }.reason.should eq("private ports are off")
      on = SwSvc::Policy.new(bridge: "crsw0", address: "10.99.0.1/24", description_prefix: "cr-test:",
        owner: /[a-z][a-z0-9-]{0,20}/, max_taps: 2, private_ports: true)
      client = switch_client(on)
      expect_raises(SwApi::Invalid) { client.bind_tap("Bad", "tap0", "02:00:00:00:00:01", "10.99.0.5") }.reason.should eq("owner")
      expect_raises(SwApi::Invalid) { client.bind_tap("web", "em0", "02:00:00:00:00:01", "10.99.0.5") }.reason.should eq("tap")
      expect_raises(SwApi::Invalid) { client.bind_tap("web", "tap0", "03:00:00:00:00:01", "10.99.0.5") }.reason.should eq("mac")
      expect_raises(SwApi::Invalid) { client.bind_tap("web", "tap0", "02:00:00:00:00:01", "10.99.0.1") }.reason.should eq("address")
      expect_raises(SwApi::Denied) { SwSvc::Server.new.bind_tap("web", "tap0", "02:00:00:00:00:01", "10.99.0.5") }.reason.should eq("unconfigured")
    end
  end

  it_on_capsicum "denies everything without a bridge" do
    with_trap_capture do |_traps|
      client = switch_client(SwSvc::Policy.new)
      expect_raises(SwApi::Denied) { client.prepare }.reason.should eq("unconfigured")
      expect_raises(SwApi::Denied) { client.tap("a", "") }.reason.should eq("unconfigured")
      expect_raises(SwApi::Denied) { client.destroy_tap("a", "tap0") }.reason.should eq("unconfigured")
      expect_raises(SwApi::Denied) { client.bridge_up }.reason.should eq("unconfigured")
      expect_raises(SwApi::Denied) { client.bind_tap("a", "tap0", "02:00:00:00:00:01", "10.0.0.2") }.reason.should eq("unconfigured")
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
    it "replaces what the kernel learned and still refuses what is bound" do
      next unless LibC.getuid == 0
      bridge = "crsw#{Random.rand(100_000)}"
      policy = SwSvc::Policy.new(bridge: bridge, address: "10.99.0.1/24", description_prefix: "cr-test:",
        owner: /[a-z][a-z0-9-]{0,20}/, max_taps: 4, modules: %w[if_bridge if_tap], private_ports: true)
      with_trap_capture do |_traps|
        client = switch_client(policy)
        begin
          client.prepare
          one = client.tap("web", "")
          two = client.tap("db", "")
          net = FreeBSD::Net.interface(bridge)

          # the guest's own MAC was learned on its own tap
          teach_bridge(one, "02:00:00:00:01:a1")
          net.bridge_addresses.any? { |e| !e.static && e.member == one && e.mac.to_s == "02:00:00:00:01:a1" }.should be_true
          client.bind_tap("web", one, "02:00:00:00:01:a1", "10.99.0.20")
          net.bridge_addresses.any? { |e| e.static && e.member == one && e.mac.to_s == "02:00:00:00:01:a1" }.should be_true

          # another guest sent one frame with that MAC: learned there, no binding, and it does not survive
          client.destroy_tap("web", one)
          one = client.tap("web", "")
          teach_bridge(two, "02:00:00:00:01:b1")
          client.bind_tap("web", one, "02:00:00:00:01:b1", "10.99.0.21")
          net.bridge_addresses.select { |e| e.mac.to_s == "02:00:00:00:01:b1" }.map(&.member).should eq([one])

          # an ARP entry that is only incomplete (the host asked, nobody answered) does not block the address
          Process.run("/sbin/ping", ["-c", "1", "-t", "1", "10.99.0.30"], output: Process::Redirect::Close, error: Process::Redirect::Close)
          client.bind_tap("db", two, "02:00:00:00:01:c1", "10.99.0.30")
          FreeBSD::Net.neighbor?("10.99.0.30", net).not_nil!.mac.to_s.should eq("02:00:00:00:01:c1")

          # a learned ARP entry with the guest's own MAC is replaced
          FreeBSD::Net.add_neighbor("10.99.0.31", "02:00:00:00:01:d1", net, replace: true)
          client.bind_tap("db", two, "02:00:00:00:01:d1", "10.99.0.31")

          # bound to another tap: still refused
          expect_raises(SwApi::Denied) { client.bind_tap("db", two, "02:00:00:00:01:b1", "10.99.0.32") }.reason.should eq("mac in use")
          expect_raises(SwApi::Denied) { client.bind_tap("db", two, "02:00:00:00:01:e1", "10.99.0.21") }.reason.should eq("address in use")
        ensure
          FreeBSD::Net.interfaces.each do |iface|
            iface.destroy if iface.kind == "tap" && iface.description.to_s.starts_with?("cr-test:")
          end
          FreeBSD::Net.interface?(bridge).try(&.destroy)
        end
      end
    end

    it "binds a tap to a MAC and an address and cleans up" do
      next unless LibC.getuid == 0
      bridge = "crsw#{Random.rand(100_000)}"
      policy = SwSvc::Policy.new(bridge: bridge, address: "10.99.0.1/24", description_prefix: "cr-test:",
        owner: /[a-z][a-z0-9-]{0,20}/, max_taps: 4, modules: %w[if_bridge if_tap], private_ports: true)
      with_trap_capture do |_traps|
        client = switch_client(policy)
        begin
          client.prepare
          one = client.tap("web", "")
          two = client.tap("db", "")
          net = FreeBSD::Net.interface(bridge)
          net.bridge_member(one).flags.private?.should be_true
          net.bridge_member(two).flags.private?.should be_true

          client.bind_tap("web", one, "02:00:00:00:00:A1", "10.99.0.10")
          net.bridge_addresses.any? { |e| e.static && e.member == one && e.mac.to_s == "02:00:00:00:00:a1" }.should be_true
          FreeBSD::Net.neighbor?("10.99.0.10", net).not_nil!.mac.to_s.should eq("02:00:00:00:00:a1")

          expect_raises(SwApi::Denied) { client.bind_tap("web", two, "02:00:00:00:00:a2", "10.99.0.11") }.reason.should eq("not owned")
          expect_raises(SwApi::Denied) { client.bind_tap("db", two, "02:00:00:00:00:a1", "10.99.0.11") }.reason.should eq("mac in use")
          expect_raises(SwApi::Denied) { client.bind_tap("db", two, "02:00:00:00:00:a2", "10.99.0.10") }.reason.should eq("address in use")

          # rebinding replaces the old entries
          client.bind_tap("web", one, "02:00:00:00:00:a3", "10.99.0.12")
          net.bridge_addresses.map(&.mac.to_s).should_not contain("02:00:00:00:00:a1")
          FreeBSD::Net.neighbor?("10.99.0.10", net).should be_nil
          client.bind_tap("db", two, "02:00:00:00:00:a1", "10.99.0.10") # free again

          client.destroy_tap("web", one)
          net.bridge_addresses.map(&.mac.to_s).should_not contain("02:00:00:00:00:a3")
          FreeBSD::Net.neighbor?("10.99.0.12", net).should be_nil
          client.destroy_tap("db", two)
          FreeBSD::Net.neighbor?("10.99.0.10", net).should be_nil
        ensure
          FreeBSD::Net.interfaces.each do |iface|
            iface.destroy if iface.kind == "tap" && iface.description.to_s.starts_with?("cr-test:")
          end
          FreeBSD::Net.interface?(bridge).try(&.destroy)
        end
      end
    end

    it "creates epairs and netgraph eifaces, tagged, limited and bound" do
      next unless LibC.getuid == 0
      bridge = "crsw#{Random.rand(100_000)}"
      ng = "crng#{Random.rand(100_000)}"
      policy = SwSvc::Policy.new(bridge: bridge, address: "10.99.0.1/24", description_prefix: "cr-test:",
        owner: /[a-z][a-z0-9-]{0,20}/, max_taps: 1, modules: %w[if_bridge if_tap if_epair ng_bridge ng_eiface ng_ether],
        private_ports: true, max_epairs: 2, ng_bridge: ng, max_eifaces: 1)
      with_trap_capture do |_traps|
        client = switch_client(policy)
        begin
          client.prepare
          net = FreeBSD::Net.interface(bridge)
          net.update { mtu 1400 }
          host = client.epair("web", "")
          host.should match(/\Aepair\d+a\z/)
          jail = host.rchop('a') + "b"
          {host, jail}.each do |name|
            FreeBSD::Net.interface(name).description.should eq("cr-test:web")
            FreeBSD::Net.interface(name).mtu.should eq(1400)
          end
          net.members.should contain(host)
          net.bridge_member(host).flags.private?.should be_true
          client.epair("web", host).should eq(host) # kept
          second = client.epair("db", host)         # not db's: a new one
          second.should_not eq(host)
          expect_raises(SwApi::LimitExceeded) { client.epair("cache", "") }.limit.should eq("epairs")

          client.bind_tap("web", host, "02:00:00:00:00:B1", "10.99.0.20")
          FreeBSD::Net.interface(jail).mac.to_s.should eq("02:00:00:00:00:b1")
          net.bridge_addresses.any? { |e| e.static && e.member == host }.should be_true
          expect_raises(SwApi::Denied) { client.bind_tap("db", host, "02:00:00:00:00:b2", "10.99.0.21") }.reason.should eq("not owned")

          expect_raises(SwApi::Denied) { client.destroy_epair("web", second) }.reason.should eq("not owned")
          client.destroy_epair("web", host)
          FreeBSD::Net.exists?(host).should be_false
          FreeBSD::Net.exists?(jail).should be_false
          FreeBSD::Net.neighbor?("10.99.0.20", net).should be_nil
          client.destroy_epair("web", host) # gone: no error
          client.destroy_epair("db", second)

          eif = client.eiface("web", "")
          eif.should match(/\Angeth\d+\z/)
          FreeBSD::Net.interface(eif).description.should eq("cr-test:web")
          FreeBSD::Net.interface(eif).mtu.should eq(1400)
          FreeBSD::Netgraph::Bridge.find(ng).not_nil!.eifaces.should contain(eif)
          client.eiface("web", eif).should eq(eif)
          expect_raises(SwApi::LimitExceeded) { client.eiface("db", "") }.limit.should eq("eifaces")
          expect_raises(SwApi::Denied) { client.destroy_eiface("db", eif) }.reason.should eq("not owned")
          client.destroy_eiface("web", eif)
          FreeBSD::Net.exists?(eif).should be_false
          client.destroy_eiface("web", eif) # gone: no error
        ensure
          FreeBSD::Net.interfaces.each do |iface|
            iface.destroy if {"tap", "epair"}.includes?(iface.kind) && iface.description.to_s.starts_with?("cr-test:")
          end
          FreeBSD::Netgraph::Bridge.find(ng).try(&.destroy)
          FreeBSD::Net.interface?(bridge).try(&.destroy)
        end
      end
    end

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
