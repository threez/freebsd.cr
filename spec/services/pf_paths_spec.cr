require "../spec_helper"
require "../privsep/spec_helper"
require "file_utils"
require "../../src/freebsd/services/pf"

# Branch-level specs of the pf service: the configuration checks, the rule
# generation for every option, hostile forwards, and `prepare` against a real
# pf (root only) with a scratch main rule set file.
private alias PfpSvc = FreeBSD::Services::PF
private alias PfpApi = FreeBSD::Services::PF::Api

private def pfp_policy(**options) : PfpSvc::Policy
  defaults = {anchor: "crpfp", uplink: "em0", bridge: "vmswitch", network: "10.77.0.0/24", gateway: "10.77.0.1",
              max_forwards: 3}
  PfpSvc::Policy.new(**defaults.merge(options))
end

private def pfp_fwd(host_port : Int32, address : String = "10.77.0.5", port : Int32 = 80, proto : String = "tcp")
  PfpSvc::Forward.new(proto, host_port, address, port)
end

# Test-only access to what the handler keeps private.
class FreeBSD::Services::PF::Server
  def try_guarded(&)
    guarded("probe") { yield }
  end
end

describe "FreeBSD::Services::PF (paths)" do
  describe PfpSvc::Policy do
    it "rejects every invalid configuration value" do
      [
        -> { PfpSvc::Policy.new(anchor: "ok/", uplink: "em0", bridge: "br", network: "10.0.0.0/24") },
        -> { PfpSvc::Policy.new(anchor: "", uplink: "em0", bridge: "br", network: "10.0.0.0/24") },
        -> { PfpSvc::Policy.new(anchor: "a\nb", uplink: "em0", bridge: "br", network: "10.0.0.0/24") },
        -> { PfpSvc::Policy.new(anchor: "a\0b", uplink: "em0", bridge: "br", network: "10.0.0.0/24") },
        -> { PfpSvc::Policy.new(anchor: "../x", uplink: "em0", bridge: "br", network: "10.0.0.0/24") },
        -> { PfpSvc::Policy.new(anchor: "a", uplink: "", bridge: "br", network: "10.0.0.0/24") },
        -> { PfpSvc::Policy.new(anchor: "a", uplink: "em0", bridge: "0br", network: "10.0.0.0/24") },
        -> { PfpSvc::Policy.new(anchor: "a", uplink: "em0", bridge: "b" * 16, network: "10.0.0.0/24") },
        -> { PfpSvc::Policy.new(anchor: "a", uplink: "em0", bridge: "br", network: "") },
        -> { PfpSvc::Policy.new(anchor: "a", uplink: "em0", bridge: "br", network: "10.0.0.0") },
        -> { PfpSvc::Policy.new(anchor: "a", uplink: "em0", bridge: "br", network: "10.0.0.0/7") },
        -> { PfpSvc::Policy.new(anchor: "a", uplink: "em0", bridge: "br", network: "10.0.0.0/31") },
        -> { PfpSvc::Policy.new(anchor: "a", uplink: "em0", bridge: "br", network: "10.0.0.0/024") },
        -> { PfpSvc::Policy.new(anchor: "a", uplink: "em0", bridge: "br", network: "10.0.0.0/2x") },
        -> { PfpSvc::Policy.new(anchor: "a", uplink: "em0", bridge: "br", network: "10.0/24") },
        -> { PfpSvc::Policy.new(anchor: "a", uplink: "em0", bridge: "br", network: "256.0.0.0/24") },
        -> { PfpSvc::Policy.new(anchor: "a", uplink: "em0", bridge: "br", network: "10.0.0.0/24", gateway: "10.0.0.999") },
        -> { PfpSvc::Policy.new(anchor: "a", uplink: "em0", bridge: "br", network: "10.0.0.0/24", gateway: "gw") },
        -> { PfpSvc::Policy.new(anchor: "a", uplink: "em0", bridge: "br", network: "10.0.0.0/24", gateway: "10.0.1.1") },
        -> { PfpSvc::Policy.new(anchor: "a", uplink: "em0", bridge: "br", network: "10.0.0.0/24", max_forwards: -1) },
        -> { PfpSvc::Policy.new(anchor: "a", uplink: "em0", bridge: "br", network: "10.0.0.0/24", guest_ports: {"tcp" => [0]}) },
        -> { PfpSvc::Policy.new(anchor: "a", uplink: "em0", bridge: "br", network: "10.0.0.0/24", guest_ports: {"udp" => [65536]}) },
        -> { PfpSvc::Policy.new(anchor: "a", uplink: "em0", bridge: "br", network: "10.0.0.0/24", reserved_ports: {0 => "x"}) },
        -> { PfpSvc::Policy.new(anchor: "a", uplink: "em0", bridge: "br", network: "10.0.0.0/24", reserved_ports: {65536 => "x"}) },
      ].each do |build|
        expect_raises(ArgumentError) { build.call }
      end
    end

    it "accepts the edges of the configuration" do
      pfp_policy(network: "10.0.0.0/8", gateway: nil).network_prefix.should eq(8)
      pfp_policy(network: "10.0.0.0/30", gateway: "10.0.0.2").network_prefix.should eq(30)
      pfp_policy(anchor: "a/b-c_d").anchor.should eq("a/b-c_d")
      pfp_policy(guest_ports: {"tcp" => [1, 65535]}, reserved_ports: {1 => "a", 65535 => "b"}).guest_ports["tcp"].should eq([1, 65535])
      PfpSvc::Policy.new.anchor.should be_nil
    end

    it "parses addresses and networks strictly" do
      PfpSvc::Policy.parse_ipv4("1.2.3.4").should eq(0x01020304_u32)
      PfpSvc::Policy.parse_ipv4("255.255.255.255").should eq(UInt32::MAX)
      ["1.2.3", "1.2.3.4.5", "256.1.1.1", "1.2.3.256", "01.2.3.4", "1..3.4", "1.2.3.-4", " 1.2.3.4", "1.2.3.4\n", "1.2.3.4\0", "",
       "1.2.3.4 ", "a.b.c.d", "1.2.3.1000"].each do |text|
        PfpSvc::Policy.parse_ipv4(text).should be_nil
      end
      PfpSvc::Policy.parse_network("10.0.0.0/24").should eq({0x0a000000_u32, 24})
      ["", "/24", "10.0.0.0/", "10.0.0.1/24", "10.0.0.0/7", "10.0.0.0/31", "10.0.0.0/2x", "10.0.0.0/123"].each do |text|
        PfpSvc::Policy.parse_network(text).should be_nil
      end
    end

    it "checks forwards at the edges of the limits and against hostile values" do
      policy = pfp_policy
      policy.check!([] of PfpSvc::Forward).should be_empty
      policy.check!([pfp_fwd(1), pfp_fwd(2), pfp_fwd(3)]).size.should eq(3)                                    # exactly the limit
      expect_raises(PfpApi::LimitExceeded) { policy.check!([pfp_fwd(1), pfp_fwd(2), pfp_fwd(3), pfp_fwd(4)]) } # one over
      expect_raises(PfpApi::LimitExceeded) { pfp_policy(max_forwards: 0).check!([pfp_fwd(1)]) }
      policy.check!([pfp_fwd(65535, "10.77.0.254", 65535)]).size.should eq(1)
      {
        {pfp_fwd(80, "10.77.0.5\n"), "address is not an IPv4 address"},
        {pfp_fwd(80, "10.77.0.5\0"), "address is not an IPv4 address"},
        {pfp_fwd(80, "10.77.0.5 "), "address is not an IPv4 address"},
        {pfp_fwd(80, "10.77.0.5/32"), "address is not an IPv4 address"},
        {pfp_fwd(80, "10.77.0.5\" pass all"), "address is not an IPv4 address"},
        {pfp_fwd(80, "0x0a4d0005"), "address is not an IPv4 address"},
        {pfp_fwd(80, "10.77.0.5" + "0" * 1000), "address is not an IPv4 address"},
        {pfp_fwd(80, "10.77.0.5", proto: "TCP"), "protocol must be tcp or udp"},
        {pfp_fwd(80, "10.77.0.5", proto: "tcp\n"), "protocol must be tcp or udp"},
        {pfp_fwd(80, "10.77.0.5", proto: "tcp; pass all"), "protocol must be tcp or udp"},
        {pfp_fwd(80, "10.77.0.5", proto: ""), "protocol must be tcp or udp"},
        {pfp_fwd(-1), "host port -1 is out of range (1..65535)"},
        {pfp_fwd(65536), "host port 65536 is out of range (1..65535)"},
        {pfp_fwd(80, port: -5), "port -5 is out of range (1..65535)"},
        {pfp_fwd(80, port: 65536), "port 65536 is out of range (1..65535)"},
        {pfp_fwd(80, "10.76.255.255"), "address is outside the guest network 10.77.0.0/24"},
        {pfp_fwd(80, "10.77.1.0"), "address is outside the guest network 10.77.0.0/24"},
      }.each do |forward, reason|
        expect_raises(PfpApi::Invalid) { policy.check!([forward]) }.reason.should eq(reason)
      end
      # the same host port on the other protocol is fine, a repeat is not
      policy.check!([pfp_fwd(80), pfp_fwd(80, proto: "udp")]).size.should eq(2)
      expect_raises(PfpApi::Invalid) { policy.check!([pfp_fwd(80), pfp_fwd(81), pfp_fwd(80)]) }
    end

    it "checks without a gateway" do
      pfp_policy(gateway: nil).check!([pfp_fwd(80, "10.77.0.1")]).size.should eq(1)
    end

    it "generates only the rules the options ask for" do
      bare = pfp_policy.definition([pfp_fwd(45000)]).to_s
      bare.should_not contain("nat on")
      bare.should_not contain("block")
      bare.should contain("pass in on vmswitch")
      bare.should contain("pass out on vmswitch")
      bare.should contain("rdr on em0 inet proto tcp from any to (em0) port = 45000 -> 10.77.0.5 port 80")

      isolated = pfp_policy(isolate_host: true, guest_ports: {"tcp" => [] of Int32, "udp" => [5300]}).definition([] of PfpSvc::Forward).to_s
      isolated.should contain("block drop in quick on vmswitch from any to (vmswitch)")
      isolated.should contain("port = 5300") # udp, the empty tcp list adds no rule
      isolated.should_not contain("proto tcp")
      isolated.should_not contain("icmp")

      full = pfp_policy(isolate_host: true, icmp_to_host: true, nat_out: true).definition([] of PfpSvc::Forward).to_s
      full.should contain("proto icmp")
      full.should contain("nat on em0")
    end

    it "writes the main rule set text and definition for the anchor" do
      policy = pfp_policy
      policy.main_conf_text.should eq("set skip on lo0\nset reassemble yes\nnat-anchor \"crpfp\"\nrdr-anchor \"crpfp\"\nbinat-anchor \"crpfp\"\nanchor \"throttle/*\"\nanchor \"crpfp\"\n")
      text = policy.main_definition.to_s
      text.should contain("nat-anchor \"crpfp\"")
      text.should contain("rdr-anchor \"crpfp\"")
      text.should contain("anchor \"crpfp\"")
      expect_raises(PfpApi::Denied) { PfpSvc::Policy.new.main_definition }
      expect_raises(PfpApi::Denied) { PfpSvc::Policy.new.main_conf_text }
    end

    it "asks for fragment reassembly unless told not to, and still knows the text without it" do
      policy = pfp_policy
      policy.reassemble?.should be_true
      policy.main_conf_text.should contain("set reassemble yes\n")
      old = "set skip on lo0\nnat-anchor \"crpfp\"\nrdr-anchor \"crpfp\"\nbinat-anchor \"crpfp\"\nanchor \"throttle/*\"\nanchor \"crpfp\"\n"
      policy.main_conf_texts.first(2).should eq([policy.main_conf_text, old])
      # what versions before the binat anchor wrote
      policy.main_conf_texts.should contain(old.sub("binat-anchor \"crpfp\"\n", "").sub("anchor \"throttle/*\"\n", ""))
      plain = pfp_policy(reassemble: false)
      plain.reassemble?.should be_false
      plain.main_conf_text.should eq(old)
      plain.main_conf_texts.first(2).should eq([policy.main_conf_text, old])
      # the option is a line before the rules: pf.conf wants options first
      text = policy.main_conf_text
      (text.index!("set reassemble") < text.index!("nat-anchor")).should be_true
    end
  end

  describe PfpSvc::Server do
    it "passes the declared errors through and logs and hides everything else" do
      server = PfpSvc::Server.new(pfp_policy)
      expect_raises(PfpApi::Denied) { server.try_guarded { raise PfpApi::Denied.new(reason: "x") } }
      expect_raises(PfpApi::Invalid) { server.try_guarded { raise PfpApi::Invalid.new(reason: "x") } }
      expect_raises(PfpApi::LimitExceeded) { server.try_guarded { raise PfpApi::LimitExceeded.new(limit: "x") } }
      expect_raises(PfpApi::Failed) { server.try_guarded { raise PfpApi::Failed.new(operation: "x") } }
      ex = expect_raises(PfpApi::Failed) { server.try_guarded { raise "secret path /etc/pf.conf" } }
      ex.operation.should eq("probe")
      ex.message.to_s.should_not contain("secret")
    end

    it "denies prepare and forwards before touching anything when unconfigured" do
      server = PfpSvc::Server.new
      expect_raises(PfpApi::Denied) { server.prepare }
      expect_raises(PfpApi::Denied) { server.forwards([] of PfpSvc::Forward) }
    end

    it "refuses a bad forward even when pf is not available (the check comes first)" do
      server = PfpSvc::Server.new(pfp_policy)
      expect_raises(PfpApi::Invalid) { server.forwards([pfp_fwd(80, "10.77.0.5; pass all")]) }
      expect_raises(PfpApi::LimitExceeded) { server.forwards((1..4).map { |i| pfp_fwd(i) }) }
    end

    it "adds an Ethernet block on the taps only when asked, and knows every text it wrote" do
      off = pfp_policy
      off.block_tap_frames?.should be_false
      off.main_conf_text.should_not contain("ether")
      off.main_definition.to_s.should_not contain("ether")
      on = pfp_policy(block_tap_frames: true)
      on.main_conf_text.should eq("set skip on lo0\nset reassemble yes\nether block in quick on tap\nnat-anchor \"crpfp\"\nrdr-anchor \"crpfp\"\nbinat-anchor \"crpfp\"\nanchor \"throttle/*\"\nanchor \"crpfp\"\n")
      on.main_definition.to_s.should contain("ether block in quick on tap")
      # a file of any earlier shape is still recognised, so it is rewritten
      [off, on, pfp_policy(reassemble: false), pfp_policy(reassemble: false, block_tap_frames: true)].each do |policy|
        on.main_conf_texts.should contain(policy.main_conf_text)
        off.main_conf_texts.should contain(policy.main_conf_text)
      end
      # pf.conf order: options, Ethernet rules, translation
      text = on.main_conf_text
      (text.index!("set reassemble") < text.index!("ether block")).should be_true
      (text.index!("ether block") < text.index!("nat-anchor")).should be_true
    end
  end

  {% if flag?(:freebsd) %}
    describe "prepare (root)" do
      it "writes the main rule set once, reloads its own, leaves a foreign one alone and reports the anchor" do
        next unless LibC.getuid == 0
        FreeBSD::Kld.ensure_loaded("pf")
        next unless FreeBSD::PF.available?
        was_running = FreeBSD::PF.status.running
        rc_conf = File.exists?("/etc/rc.conf") ? File.read("/etc/rc.conf") : nil
        dir = File.join(Dir.tempdir, "crpfp#{Random.rand(100_000)}")
        Dir.mkdir(dir)
        conf = File.join(dir, "pf.conf")
        anchor = "crpfp#{Random.rand(100_000)}"
        begin
          server = PfpSvc::Server.new(pfp_policy(anchor: anchor, main_conf: conf))
          # no file: written (0644) and loaded, the anchor is called
          server.prepare.should be_true
          File.read(conf).should eq(server.policy.main_conf_text)
          (File.info(conf).permissions.value & 0o777).should eq(0o644)
          FreeBSD::PF.status.running.should be_true
          FreeBSD::RC::Conf.get("pf_enable").should eq("YES")
          # our own file: loaded again
          server.prepare.should be_true
          # a file an older version wrote (no reassemble line) is brought up to date
          File.write(conf, "set skip on lo0\nnat-anchor \"#{anchor}\"\nrdr-anchor \"#{anchor}\"\nanchor \"#{anchor}\"\n")
          server.prepare.should be_true
          File.read(conf).should eq(server.policy.main_conf_text)
          File.read(conf).should contain("set reassemble yes")
          FreeBSD::PF.reassemble?.should be_true # and pf runs with it
          # with reassemble off the file keeps the plain text
          plain = PfpSvc::Server.new(pfp_policy(anchor: anchor, main_conf: conf, reassemble: false))
          plain.prepare.should be_true
          File.read(conf).should eq(plain.policy.main_conf_text)
          File.read(conf).should_not contain("reassemble")
          FreeBSD::PF.reassemble?.should be_false
          server.prepare.should be_true
          File.read(conf).should contain("set reassemble yes")
          FreeBSD::PF.reassemble?.should be_true
          # the Ethernet rule on the taps comes and goes with the option
          tapped = PfpSvc::Server.new(pfp_policy(anchor: anchor, main_conf: conf, block_tap_frames: true))
          tapped.prepare.should be_true
          File.read(conf).should eq(tapped.policy.main_conf_text)
          FreeBSD::PF.ether_rules.map(&.interface).should contain("tap")
          server.prepare.should be_true
          File.read(conf).should_not contain("ether")
          FreeBSD::PF.ether_rules.should be_empty
          # a foreign file (also a symlink and a directory) is never overwritten or followed
          FreeBSD::PF.load(FreeBSD::PF.ruleset { }, anchor: "") # the kernel no longer calls the anchor
          FreeBSD::PF.set_reassemble(false)
          File.write(conf, "# mine\n")
          server.prepare.should be_false
          File.read(conf).should eq("# mine\n")
          FreeBSD::PF.reassemble?.should be_false # an operator's rule set decides for itself
          File.delete(conf)
          File.symlink(File.join(dir, "elsewhere"), conf)
          server.prepare.should be_false
          File.exists?(File.join(dir, "elsewhere")).should be_false
          File.delete(conf)
          Dir.mkdir(conf)
          server.prepare.should be_false
          Dir.delete(conf)
          # with edit_main_conf an operator's file gets the missing calls, once
          editing = PfpSvc::Server.new(pfp_policy(anchor: anchor, main_conf: conf, edit_main_conf: true))
          File.write(conf, "# mine\nset skip on lo0\npass\n")
          editing.prepare.should be_true
          edited = File.read(conf)
          edited.should start_with("# mine\nset skip on lo0\nnat-anchor")
          edited.should end_with("pass\nanchor \"#{anchor}\"\n")
          editing.prepare.should be_true
          File.read(conf).should eq(edited)
          FreeBSD::PF.load(FreeBSD::PF.ruleset { }, anchor: "") # as after a boot without pf
          editing.prepare.should be_true
          FreeBSD::PF.rules("").compact_map(&.anchor_call).size.should eq(4)
          File.write(conf, "pass bogus\n")
          expect_raises(PfpApi::Failed) { editing.prepare }
          File.read(conf).should eq("pass bogus\n")
          File.delete(conf)
          # an unwritable place: Failed, no path in the error
          broken = PfpSvc::Server.new(pfp_policy(anchor: anchor, main_conf: File.join(dir, "missing", "pf.conf")))
          ex = expect_raises(PfpApi::Failed) { broken.prepare }
          ex.operation.should eq("prepare")
          ex.message.to_s.should_not contain(dir)
        ensure
          FreeBSD::PF.flush(anchor, tables: true) rescue nil
          FreeBSD::PF.load(FreeBSD::PF.ruleset { }, anchor: "") rescue nil
          FreeBSD::PF.skip("lo0", false) rescue nil # the pf.conf had `set skip on lo0`
          FreeBSD::PF.disable unless was_running
          if rc_conf
            File.write("/etc/rc.conf", rc_conf)
          else
            File.delete?("/etc/rc.conf")
          end
          FileUtils.rm_rf(dir)
        end
      end
    end
  {% end %}
end
