require "./spec_helper"

# Root-only (CI): tables, cross-checked against `pfctl -T`.
describe "FreeBSD::PF::Table (root)" do
  it "creates, changes, tests and destroys a table" do
    pending!("requires root") unless PF_ROOT
    anchor = test_anchor("tables")
    table = FreeBSD::PF::Table.create("blocklist", ["192.0.2.1", "198.51.100.0/24"], anchor: anchor)
    begin
      table.name.should eq("blocklist")
      table.persist?.should be_true
      table.active?.should be_true
      FreeBSD::PF::Table.exists?("blocklist", anchor: anchor).should be_true
      FreeBSD::PF::Table.find?("missing", anchor: anchor).should be_nil
      expect_raises(FreeBSD::PF::ExistsError) { FreeBSD::PF::Table.create("blocklist", anchor: anchor) }

      table.addresses.map(&.to_s).sort!.should eq(["192.0.2.1", "198.51.100.0/24"])
      table.size.should eq(2)
      show = -> { pfcmd("pfctl", "-a", anchor, "-t", "blocklist", "-T", "show").lines.map(&.strip).reject(&.empty?).sort! }
      show.call.should eq(["192.0.2.1", "198.51.100.0/24"])

      table.add("192.0.2.2", "192.0.2.1").should eq(1)
      table.add(["2001:db8::/32"]).should eq(1)
      table.delete("192.0.2.1", "203.0.113.1").should eq(1)
      show.call.should eq(["192.0.2.2", "198.51.100.0/24", "2001:db8::/32"])

      table.includes?("198.51.100.200").should be_true
      table.includes?("2001:db8::42").should be_true
      table.includes?("203.0.113.1").should be_false
      expect_raises(ArgumentError) { table.includes?("10.0.0.0/8") }

      table.add("!198.51.100.7")
      table.includes?("198.51.100.7").should be_false

      added, deleted, _changed = table.replace(["203.0.113.0/24", "192.0.2.2"])
      added.should eq(1)
      deleted.should eq(3)
      show.call.should eq(["192.0.2.2", "203.0.113.0/24"])

      pfcmd("pfctl", "-a", anchor, "-t", "blocklist", "-T", "add", "10.0.0.1")
      table.addresses.map(&.to_s).should contain("10.0.0.1")

      stats = table.stats
      stats.count.should eq(3)
      stats.name.should eq("blocklist")
      stats.anchor.should eq(anchor)
      stats.matches.should eq(0)
      stats.rule_references.should eq(0)
      table.clear_stats

      table.const = true
      FreeBSD::PF::Table.find("blocklist", anchor: anchor).const?.should be_true
      table.const = false
      table.persist = true

      table.clear.should eq(3)
      table.addresses.should be_empty
    ensure
      table.destroy
    end
    FreeBSD::PF::Table.exists?("blocklist", anchor: anchor).should be_false
    expect_raises(FreeBSD::PF::Error) { table.destroy }
  end

  it "keeps per-entry counters for counters tables" do
    pending!("requires root") unless PF_ROOT
    anchor = test_anchor("counters")
    table = FreeBSD::PF::Table.create("counted", ["192.0.2.0/24"], anchor: anchor, counters: true)
    begin
      table.counters?.should be_true
      stats = table.address_stats
      stats.size.should eq(1)
      stats.first.address.to_s.should eq("192.0.2.0/24")
      stats.first.passed_in.packets.should eq(0)
    ensure
      table.destroy
    end
  end

  it "lists the tables of every anchor" do
    pending!("requires root") unless PF_ROOT
    anchor = test_anchor("all")
    table = FreeBSD::PF::Table.create("everywhere", anchor: anchor)
    begin
      FreeBSD::PF::Table.all(all: true).map { |t| {t.anchor, t.name} }.should contain({anchor, "everywhere"})
      FreeBSD::PF::Table.all(anchor).map(&.name).should eq(["everywhere"])
    ensure
      table.destroy
    end
  end
end
