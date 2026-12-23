require "./spec_helper"

# Root-only (CI): status, timeouts, limits and interfaces, cross-checked
# against pfctl. Every setting changed is restored.
describe "FreeBSD::PF status (root)" do
  it "is available and reports its status" do
    pending!("requires root") unless PF_ROOT
    FreeBSD::PF.available?.should be_true
    status = FreeBSD::PF.status
    info = pfcmd("pfctl", "-si")
    info.should contain(status.running ? "Status: Enabled" : "Status: Disabled")
    status.counters.keys.should contain("match")
    status.limit_counters.keys.should contain("max-src-conn")
    status.state_counters.keys.should eq(["searches", "inserts", "removals"])
    status.since.should be <= Time.utc
    status.checksum.size.should eq(32)
  end

  it "enables and disables pf" do
    pending!("requires root") unless PF_ROOT
    was_running = FreeBSD::PF.running?
    begin
      FreeBSD::PF.disable if was_running
      FreeBSD::PF.running?.should be_false
      FreeBSD::PF.disable.should be_false
      # The main rule set of the CI VM is empty: enabling passes everything.
      FreeBSD::PF.enable.should be_true
      FreeBSD::PF.enable.should be_false
      FreeBSD::PF.running?.should be_true
      pfcmd("pfctl", "-si").should contain("Status: Enabled")
    ensure
      was_running ? FreeBSD::PF.enable : FreeBSD::PF.disable
    end
  end

  it "reads and sets timeouts and limits" do
    pending!("requires root") unless PF_ROOT
    FreeBSD::PF.timeout("tcp.established").should eq(pfcmd("pfctl", "-st").match!(/tcp\.established\s+(\d+)s/)[1].to_u32)
    FreeBSD::PF.timeouts["udp.first"].should eq(FreeBSD::PF.timeout(:udp_first))
    old = FreeBSD::PF.set_timeout("tcp.established", 7200)
    begin
      FreeBSD::PF.timeout("tcp.established").should eq(7200)
      pfcmd("pfctl", "-st").should match(/tcp\.established\s+7200s/)
    ensure
      FreeBSD::PF.set_timeout("tcp.established", old)
    end
    expect_raises(ArgumentError) { FreeBSD::PF.timeout("bogus") }

    limit = FreeBSD::PF.limit("states")
    pfcmd("pfctl", "-sm").should match(/states\s+hard limit\s+#{limit}/)
    FreeBSD::PF.limits.keys.should contain("table-entries")
    old_limit = FreeBSD::PF.set_limit(:src_nodes, 12345)
    begin
      FreeBSD::PF.limit("src-nodes").should eq(12345)
    ensure
      FreeBSD::PF.set_limit("src-nodes", old_limit)
    end
  end

  it "turns fragment reassembly on and off and reads it back" do
    pending!("requires root") unless PF_ROOT
    was = {FreeBSD::PF.reassemble?, FreeBSD::PF.reassemble_no_df?}
    begin
      FreeBSD::PF.set_reassemble(false)
      FreeBSD::PF.reassemble?.should be_false
      FreeBSD::PF.reassemble_no_df?.should be_false
      FreeBSD::PF.set_reassemble(true)
      FreeBSD::PF.reassemble?.should be_true
      FreeBSD::PF.reassemble_no_df?.should be_false
      FreeBSD::PF.set_reassemble(true, no_df: true)
      FreeBSD::PF.reassemble?.should be_true
      FreeBSD::PF.reassemble_no_df?.should be_true
      FreeBSD::PF.set_reassemble(false, no_df: true) # off wins: the flag alone means nothing
      FreeBSD::PF.reassemble?.should be_false
      FreeBSD::PF.reassemble_no_df?.should be_false
    ensure
      FreeBSD::PF.set_reassemble(was[0], no_df: was[1])
    end
  end

  it "lists interfaces and sets skip" do
    pending!("requires root") unless PF_ROOT
    names = FreeBSD::PF.interfaces.map(&.name)
    names.should contain("lo0")
    names.should contain("all")
    begin
      FreeBSD::PF.skip("lo0")
      FreeBSD::PF.interfaces("lo0").first.skip?.should be_true
      pfcmd("pfctl", "-sI", "-v").should match(/lo0.*\(skip\)/)
    ensure
      FreeBSD::PF.skip("lo0", false)
    end
    FreeBSD::PF.interfaces("lo0").first.skip?.should be_false
  end

  it "sets the debug level and status interface" do
    pending!("requires root") unless PF_ROOT
    original = FreeBSD::PF.status.debug
    begin
      FreeBSD::PF.debug = :misc
      FreeBSD::PF.status.debug.should eq(FreeBSD::PF::DebugLevel::Misc)
    ensure
      FreeBSD::PF.debug = original
    end
    FreeBSD::PF.status_interface = "lo0"
    FreeBSD::PF.status.interface.should eq("lo0")
    FreeBSD::PF.status_interface = nil
    FreeBSD::PF.status.interface.should be_nil
    FreeBSD::PF.clear_source_nodes
  end
end
