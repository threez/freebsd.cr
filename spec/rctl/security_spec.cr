require "./spec_helper"

describe "FreeBSD::Rctl.replace_plan (JAIL-11)" do
  it "adds only the new rules and removes only the ones that are not in the file" do
    keep = FreeBSD::Rctl::Rule.parse("jail:web:pcpu:deny=50")
    stale = FreeBSD::Rctl::Rule.parse("jail:old:maxproc:deny=10")
    fresh = FreeBSD::Rctl::Rule.parse("user:0:nthr:log=500/process")
    to_add, to_remove = FreeBSD::Rctl.replace_plan([keep, stale], [keep, fresh])
    to_add.map(&.to_s).should eq([fresh.to_s])
    to_remove.map(&.to_s).should eq([stale.to_s])
  end

  it "does nothing when the file matches the database" do
    rule = FreeBSD::Rctl::Rule.parse("jail:web:pcpu:deny=50")
    to_add, to_remove = FreeBSD::Rctl.replace_plan([rule], [rule])
    to_add.should be_empty
    to_remove.should be_empty
  end

  it "never lists a rule of the file for removal, so no limit is dropped in between" do
    rules = ["jail:a:pcpu:deny=10", "jail:b:pcpu:deny=20"].map { |text| FreeBSD::Rctl::Rule.parse(text) }
    _, to_remove = FreeBSD::Rctl.replace_plan(rules, rules.reverse)
    to_remove.should be_empty
  end
end
