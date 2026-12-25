require "./spec_helper"

describe FreeBSD::PF::EtherAddress do
  it "parses and prints MAC addresses with masks and negation like pfctl" do
    FreeBSD::PF::EtherAddress.parse("02:00:00:00:00:01").to_s.should eq("02:00:00:00:00:01")
    FreeBSD::PF::EtherAddress.parse("! 2:0:0:0:0:1").to_s.should eq("! 02:00:00:00:00:01")
    FreeBSD::PF::EtherAddress.parse("02:00:00:00:00:00/24").to_s.should eq("02:00:00:00:00:00/24")
    FreeBSD::PF::EtherAddress.parse("02:00:00:00:00:00&ff:00:ff:00:00:00").to_s.should eq("02:00:00:00:00:00&ff:00:ff:00:00:00")
    FreeBSD::PF::EtherAddress.parse("02:00:00:00:00:00/24").mask.should eq(Bytes[0xff, 0xff, 0xff, 0, 0, 0])
    expect_raises(FreeBSD::PF::InvalidError) { FreeBSD::PF::EtherAddress.parse("02:00:00:00:00") }
    expect_raises(FreeBSD::PF::InvalidError) { FreeBSD::PF::EtherAddress.parse("02:00:00:00:00:00/49") }
  end
end

describe FreeBSD::PF::EtherRule do
  it "builds layer-2 rules with the DSL and prints them like pfctl -se" do
    definition = FreeBSD::PF.ruleset do
      ether :block, :in, on: "bridge0", quick: true, proto: :arp, from: "02:00:00:00:00:01"
      ether :pass, :out, on: "!em0", proto: 0x0800, l3_to: "192.0.2.0/24", tag: "L2", label: "ip"
      ether :match, to: "02:00:00:00:00:00/24", tagged: "!L2"
      ether :pass, :in, on: "bridge0", tag: "SHAPED", dnpipe: 5
    end
    definition.ether_rules.map(&.to_s).should eq([
      "ether block in quick on bridge0 proto 0x0806 from 02:00:00:00:00:01 l3 all",
      "ether pass out on ! em0 proto 0x0800 l3 from any to 192.0.2.0/24 label \"ip\" tag L2",
      "ether match to 02:00:00:00:00:00/24 l3 all ! tagged L2",
      "ether pass in on bridge0 l3 all tag SHAPED dnpipe 5",
    ])
  end

  it "round-trips through the kernel's ether rule nvlist" do
    {% if flag?(:freebsd) %}
      definition = FreeBSD::PF.ruleset do
        ether :block, :in, on: "bridge0", quick: true, proto: :arp, from: "! 02:00:00:00:00:01"
        ether :pass, :out, proto: :ip, l3_from: "<lan>", l3_to: "192.0.2.0/24", tag: "L2", ridentifier: 7
        ether :pass, :in, on: "bridge0", dnpipe: 5
        ether :match, dnqueue: 6
      end
      definition.ether_rules.each do |rule|
        builder = FreeBSD::NVList::Builder.new
        rule.to_nv(builder)
        decoded = FreeBSD::PF::EtherRule.from_nv(FreeBSD::NVList::PullParser.new(builder.to_unsafe))
        decoded.should eq(rule)
        decoded.to_s.should eq(rule.to_s)
        builder.close
      end
    {% else %}
      pending!("FreeBSD only")
    {% end %}
  end

  it "calls Ethernet anchors, by name or with an inline block" do
    definition = FreeBSD::PF.ruleset do
      ether_anchor "guests/*", :in, on: "bridge0", quick: true, proto: :ip
      ether_anchor("arp", proto: :arp) { ether :block, from: "02:00:00:00:00:01" }
    end
    definition.ether_rules.map(&.to_s).should eq([
      "ether anchor \"guests/*\" in quick on bridge0 proto 0x0800 l3 all",
      "ether anchor \"arp\" proto 0x0806 l3 all",
    ])
    definition.anchors["arp"].ether_rules.map(&.to_s).should eq(["ether block from 02:00:00:00:00:01 l3 all"])
    problems = FreeBSD::PF::Definition.new.tap do |d|
      d.ether_anchor "../x"
      d.ether_anchor("a/b") { }
    end.all_problems.join("\n")
    problems.should contain("ether anchor: bad name")
    problems.should contain("cannot have '/'")
  end

  it "reports bad layer-2 options" do
    problems = FreeBSD::PF::Definition.new.tap do |d|
      d.ether :drop
      d.ether :pass, proto: :ipx
      d.ether :pass, from: "zz"
      d.ether :pass, dnpipe: 1, dnqueue: 2
      d.ether :pass, dnpipe: 0
    end.all_problems.join("\n")
    problems.should contain("passes, blocks or matches")
    problems.should contain("unknown proto")
    problems.should contain("invalid MAC address")
    problems.should contain("give dnpipe or dnqueue, not both")
    problems.should contain("dummynet numbers must be 1..65535")
  end
end
