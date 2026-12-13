require "./spec_helper"
require "../../src/freebsd/net"

# devd runs by default; start it when the VM image has it off.
private def ensure_devd : Nil
  return if FreeBSD::Devd.running?
  Process.run("/usr/sbin/service", ["devd", "onestart"], output: STDERR, error: STDERR)
  50.times do
    return if FreeBSD::Devd.running?
    sleep 0.1.seconds
  end
  fail "devd is not running and did not start"
end

# Root-only (CI): events from the real devd.
describe "FreeBSD::Devd (root)" do
  it "receives interface attach and detach events" do
    pending!("requires root") unless DEVD_ROOT
    ensure_devd
    devd = FreeBSD::Devd.open
    begin
      devd.path.should eq(FreeBSD::Devd::SEQPACKET_PIPE)
      a, _b = FreeBSD::Net.epair
      name = a.name
      begin
        attach = devd.wait_for(system: "IFNET", subsystem: name, type: "ATTACH", timeout: 10.seconds)
        attach.should_not be_nil
        attach.try(&.notify?).should be_true
      ensure
        a.destroy
      end
      devd.wait_for(system: "IFNET", subsystem: name, type: "DETACH", timeout: 10.seconds).should_not be_nil
    ensure
      devd.close
    end
  end

  it "delivers events to several clients and over the stream socket" do
    pending!("requires root") unless DEVD_ROOT
    ensure_devd
    stream = FreeBSD::Devd.open(FreeBSD::Devd::STREAM_PIPE)
    events = FreeBSD::Devd.open.channel(system: "IFNET", type: "ATTACH")
    begin
      a, _b = FreeBSD::Net.epair
      begin
        stream.wait_for(system: "IFNET", subsystem: a.name, type: "ATTACH", timeout: 10.seconds).should_not be_nil
        received = nil
        select
        when event = events.receive
          received = event
        when timeout(10.seconds)
        end
        received.try(&.subsystem).should match(/\Aepair\d+[ab]\z/)
      ensure
        a.destroy
      end
    ensure
      stream.close
    end
  end

  it "receives rctl devctl matches" do
    pending!("requires root") unless DEVD_ROOT
    pending!("RACCT is off") unless FreeBSD::Rctl.enabled?
    ensure_devd
    devd = FreeBSD::Devd.open
    # The rule is inherited by the shell's children, whose exec grows
    # their virtual memory past the 1-byte limit.
    child = Process.new("/bin/sh", ["-c", "sleep 1; for i in 1 2 3 4 5; do /bin/echo x >/dev/null; sleep 0.2; done"])
    rule = FreeBSD::Rctl.add(FreeBSD::Rctl.process(child.pid), :vmemoryuse, 1, :devctl)
    begin
      match = devd.receive_rctl(10.seconds)
      match.should_not be_nil
      if match
        match.resource.should eq(FreeBSD::Rctl::Resource::Vmemoryuse)
        match.rule.action.should eq(FreeBSD::Rctl::Action::DEVCTL)
        match.rule.amount.should eq(1)
        match.ruid.should eq(0)
        match.host?.should be_true
      end
    ensure
      FreeBSD::Rctl.remove(rule) rescue nil
      child.wait
      devd.close
    end
  end
end
