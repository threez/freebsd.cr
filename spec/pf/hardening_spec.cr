require "./spec_helper"

private alias HardPF = FreeBSD::PF

describe "FreeBSD::PF input hardening" do
  it "refuses NUL bytes in netlink strings and nvlist strings (PF-1)" do
    io = IO::Memory.new
    expect_raises(HardPF::InvalidError, /NUL/) { HardPF::Netlink.attr_string(io, 1, "em0\0evil") }
    io.size.should eq(0)
    HardPF::Netlink.attr_string(io, 1, "em0")
    io.size.should be > 0
    {% if flag?(:freebsd) %}
      builder = FreeBSD::NVList::Builder.new
      expect_raises(HardPF::InvalidError, /NUL/) { HardPF.nv_string(builder, "ifname", "em0\0evil") }
      HardPF.nv_string(builder, "ifname", "em0")
    {% end %}
  end

  it "refuses NUL bytes in addresses and DSL names (PF-1)" do
    expect_raises(ArgumentError, /NUL/) { HardPF::Address.parse("1.2.3.4\0junk") }
    expect_raises(HardPF::RuleError) { HardPF.ruleset(&.pass(on: "em0\0x")) }
    expect_raises(HardPF::RuleError) { HardPF.ruleset(&.pass(label: "a\0b")) }
    expect_raises(HardPF::RuleError) { HardPF.ruleset(&.pass(tag: "a\0b")) }
    expect_raises(HardPF::RuleError) { HardPF.ruleset(&.pass(tagged: "a\0b")) }
    HardPF.ruleset(&.pass(on: "em0", label: "ok", tag: "t")).rules.size.should eq(1)
  end

  it "refuses anchor names that climb or are malformed (PF-2)" do
    ["../other", "a/../b", "a//b", "/abs", "a/", ".", "a/./b", "a\0b", "a/*/b"].each do |name|
      HardPF.anchor_problem(name, wildcard: true).should_not be_nil
      expect_raises(HardPF::InvalidError) { HardPF.rules(name) }
      expect_raises(HardPF::InvalidError) { HardPF.anchors(name) }
      expect_raises(HardPF::InvalidError) { HardPF.load(anchor: name) { pass } }
      expect_raises(HardPF::InvalidError) { HardPF.flush(name) }
      expect_raises(HardPF::RuleError) { HardPF.ruleset(&.anchor(name)) }
    end
    expect_raises(HardPF::RuleError) { HardPF.ruleset(&.anchor("..") { pass }) }
    HardPF.anchor_problem("myapp/web").should be_nil
    HardPF.anchor_problem("myapp/*", wildcard: true).should be_nil
    HardPF.anchor_problem("myapp/*").should_not be_nil
    HardPF.anchor_problem("", allow_empty: true).should be_nil
    HardPF.ruleset(&.anchor("myapp/*")).rules.size.should eq(1)
  end

  it "does not flush the main rule set unless told to (PF-4)" do
    expect_raises(HardPF::InvalidError, /main: true/) { HardPF.flush("") }
    expect_raises(HardPF::InvalidError, /main: true/) { HardPF.flush("", tables: true) }
  end

  it "bounds list fetches by size and rounds (PF-6)" do
    HardPF.grow_capacity("op", 100, 40, 1).should eq(116)
    expect_raises(HardPF::SystemError, /too large/) { HardPF.grow_capacity("op", 100, 40, 9) }
    expect_raises(HardPF::SystemError, /too large/) { HardPF.grow_capacity("op", 10_000_000, 64, 1) }
  end
end
