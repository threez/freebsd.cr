require "./spec_helper"
require "../../src/freebsd/host/process"

private alias H = FreeBSD::Host

private def ps_field(pid : Int, field : String, flags : Array(String) = [] of String) : String
  host_cmd("/bin/ps", [*flags, "-o", "#{field}=", "-p", pid.to_s]).strip
end

describe FreeBSD::Host::ProcessSampler do
  it "reports rss, vsz and time like ps" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    pid = Process.pid
    usage = H::ProcessSampler.new.sample(pid).not_nil!
    usage.pid.should eq(pid)
    usage.command.should_not be_empty
    usage.threads.should be >= 1
    # ps runs a moment later, so RSS can have moved a little
    cli_rss = ps_field(pid, "rss").to_u64 * 1024
    (usage.resident_size.to_i64 - cli_rss.to_i64).abs.should be < 4_i64 * 1_048_576
    usage.resident_size.should be > 0
    cli_vsz = ps_field(pid, "vsz").to_u64 * 1024
    (usage.virtual_size.to_i64 - cli_vsz.to_i64).abs.should be < 64_i64 * 1_048_576
    usage.virtual_size.should be >= usage.resident_size
    # ps time is "[dd-][hh:]mm:ss.cc"; the runtime only grows
    cli_time = ps_field(pid, "time")
    usage.runtime.should be >= 0.seconds
    parts = cli_time.split(':')
    seconds = parts.map(&.to_f).reduce(0.0) { |sum, part| sum * 60 + part }
    usage.runtime.total_seconds.should be_close(seconds, 2.0)
    usage.raw_cpu_percent.should be >= 0.0
  end

  it "reports the kernel's raw %cpu like ps -C" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    # an idle child (this process's own %cpu moves too fast to compare
    # across two reads); fork copies the parent's pctcpu, which ps -C
    # hides until ki_swtime ticks over, so both read 0 here
    child = Process.new("/bin/sleep", ["30"])
    begin
      sleep 100.milliseconds
      usage = H::ProcessSampler.new.sample(child.pid).not_nil!
      usage.raw_cpu_percent.should be_close(ps_field(child.pid, "%cpu", ["-C"]).to_f, 1.0)
    ensure
      child.terminate
      child.wait
    end
  end

  it "measures a busy process over the interval between samples" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    sampler = H::ProcessSampler.new
    pid = Process.pid
    first = sampler.sample(pid).not_nil!
    burn_cpu(500.milliseconds)
    second = sampler.sample(pid).not_nil!
    second.runtime.should be > first.runtime
    # one spinning thread: around one CPU (100), allowing scheduling noise
    second.cpu_percent.should be > 50.0
    second.cpu_percent.should be < 150.0
    # idle again: the next interval is much lower
    sleep 300.milliseconds
    third = sampler.sample(pid).not_nil!
    third.cpu_percent.should be < 20.0
  end

  it "samples a child by its pid, and sees it end" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    sampler = H::ProcessSampler.new
    child = Process.new("/bin/sleep", ["30"])
    begin
      sampler.sample(child.pid).not_nil!
      sleep 300.milliseconds
      # The first sample is the lifetime average, which a fresh fork's exec
      # work dominates; an idle process is idle over a real interval.
      usage = sampler.sample(child.pid).not_nil!
      usage.command.should eq("sleep")
      usage.cpu_percent.should be < 50.0
      usage.resident_size.should be > 0
      sampler.sample([child.pid, Process.pid]).map(&.pid).should eq([child.pid, Process.pid])
    ensure
      child.terminate
      child.wait
    end
    sampler.sample(child.pid).should be_nil
    sampler.sample([child.pid]).should be_empty
  end

  it "samples every process and includes this one" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    sampler = H::ProcessSampler.new
    all = sampler.sample_all
    all.map(&.pid).should contain(Process.pid)
    all.size.should be >= host_cmd("/bin/ps", ["-ax", "-o", "pid="]).lines.size // 2
    sampler.forget(Process.pid)
  end

  it "restarts the measurement for a reused pid" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    sampler = H::ProcessSampler.new
    first = sampler.sample(Process.pid).not_nil!
    sampler.forget(Process.pid)
    # a fresh measurement is the lifetime average: runtime over age
    again = sampler.sample(Process.pid).not_nil!
    again.cpu_percent.should be >= 0.0
    again.runtime.should be >= first.runtime
  end
end
