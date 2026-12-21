require "../spec_helper"
require "../../src/freebsd/audit"
require "../../src/freebsd/jail/all"

private alias Trail = FreeBSD::Audit::Trail

# Root with auditing enabled (CI starts auditd): live records from
# auditpipe(4) and the trail files auditd writes.
private def audit_root? : Bool
  {% if flag?(:freebsd) %}
    LibC.getuid == 0 && File.exists?(FreeBSD::Audit::Pipe::DEVICE) && !Trail.current.nil?
  {% else %}
    false
  {% end %}
end

# Reads the pipe in another fiber until `match` accepts a record, or gives
# up after `timeout` (closing the pipe ends the reading fiber).
private def wait_for(pipe : FreeBSD::Audit::Pipe, timeout : Time::Span = 15.seconds, &match : Trail::Record -> Bool) : Trail::Record?
  found = Channel(Trail::Record?).new(1)
  spawn do
    pipe.each do |record|
      if match.call(record)
        found.send(record)
        break
      end
    end
  rescue IO::Error
    found.send(nil) rescue nil
  end
  select
  when record = found.receive
    record
  when timeout(timeout)
    pipe.close
    nil
  end
end

private def marker(name : String) : String
  "craudit-#{name}-#{Process.pid}-#{Random.rand(1_000_000)}"
end

describe "FreeBSD::Audit::Trail (root)" do
  it "streams exec records from auditpipe(4) with preselection" do
    pending!("requires root and a running auditd") unless audit_root?
    FreeBSD::Audit::Pipe.open(classes: "ex") do |pipe|
      pipe.mode.should eq(FreeBSD::Audit::Pipe::PRESELECT_MODE_LOCAL)
      pipe.preselection.should eq({["ex"], ["ex"]})
      range = pipe.queue_limit_range
      pipe.queue_limit = range.end
      pipe.queue_limit.should eq(range.end)
      pipe.flush
      tag = marker("exec")
      spawn { Process.run("/bin/echo", [tag], output: Process::Redirect::Close) }
      record = wait_for(pipe) { |entry| !!entry.exec_args.try(&.includes?(tag)) }.not_nil!
      record.exec_args.should eq(["/bin/echo", tag])
      record.classes.should contain("ex")
      record.success?.should be_true
      record.subject.try(&.euid).should eq(0)
      record.paths.should contain("/bin/echo")
      record.jail.should be_nil
      pipe.stats.reads.should be > 0
    end
  end

  it "receives the writer's records and finds them in the trail" do
    pending!("requires root and a running auditd") unless audit_root?
    tag = marker("user")
    FreeBSD::Audit::Pipe.open do |pipe|
      FreeBSD::Audit::Event.write(FreeBSD::Audit::AUE.new(32768_u16)) do |r|
        r.subject
        r.text tag
        r.address "192.0.2.9"
        r.return_success
      end
      record = wait_for(pipe, &.texts.includes?(tag)).not_nil!
      record.event.should eq(32768)
      record.addresses.should eq(["192.0.2.9"])
      record.subject.try(&.pid).should eq(Process.pid)
    end

    # auditd writes it to the trail; rotate (audit -n) and read it back
    # from the finished file.
    filter = Trail::Filter.new(events: [32768])
    finished = nil
    30.times do
      Process.run("/usr/sbin/audit", ["-n"])
      sleep 0.5.seconds
      finished = Trail.files.reverse.find do |path|
        !path.ends_with?(".not_terminated") && Trail.records(path, filter).any?(&.texts.includes?(tag))
      end
      break if finished
    end
    finished.should_not be_nil
    Trail.current.should_not eq(finished)
  end

  it "attributes records to jails" do
    pending!("requires root and a running auditd") unless audit_root?
    name = "craudit#{Process.pid}"
    tag = marker("jail")
    FreeBSD::Audit::Pipe.open(classes: "ex") do |pipe|
      jail = FreeBSD::Jail.create(name) { path "/"; persist }
      begin
        spawn { jail.run("/bin/echo", [tag], output: Process::Redirect::Close) }
        record = wait_for(pipe) { |entry| !!entry.exec_args.try(&.includes?(tag)) }.not_nil!
        record.jail.should eq(name)
        Trail::Filter.new(jail: name).matches?(record).should be_true
        Trail::Filter.new(jail: "").matches?(record).should be_false
      ensure
        jail.remove
      end
    end
  end
end
