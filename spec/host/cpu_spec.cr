require "./spec_helper"

private alias H = FreeBSD::Host

describe "FreeBSD::Host CPU" do
  it "computes percentages between two readings" do
    before = H::CpuTimes.new(100_i64, 0_i64, 50_i64, 10_i64, 840_i64)
    now = H::CpuTimes.new(130_i64, 10_i64, 70_i64, 10_i64, 880_i64)
    usage = H::CpuUsage.between(before, now)
    # deltas: user 30, nice 10, system 20, interrupt 0, idle 40 of 100
    usage.user.should eq(30.0)
    usage.nice.should eq(10.0)
    usage.system.should eq(20.0)
    usage.interrupt.should eq(0.0)
    usage.idle.should eq(40.0)
    usage.busy.should eq(60.0)
  end

  it "gives zeros without elapsed ticks and ignores counters going backwards" do
    times = H::CpuTimes.new(1_i64, 2_i64, 3_i64, 4_i64, 5_i64)
    H::CpuUsage.between(times, times).busy.should eq(0.0)
    reset = H::CpuTimes.new(0_i64, 0_i64, 0_i64, 0_i64, 10_i64)
    usage = H::CpuUsage.between(times, reset)
    usage.user.should eq(0.0)
    usage.idle.should eq(100.0)
  end

  it "sums and totals counters" do
    a = H::CpuTimes.new(1_i64, 2_i64, 3_i64, 4_i64, 5_i64)
    (a + a).should eq(H::CpuTimes.new(2_i64, 4_i64, 6_i64, 8_i64, 10_i64))
    a.total.should eq(15)
    a.busy.should eq(10)
    H::CpuTimes.from([9_i64, 1_i64, 2_i64, 3_i64, 4_i64, 5_i64, 6_i64, 7_i64, 8_i64, 9_i64], 5).should eq(H::CpuTimes.new(5_i64, 6_i64, 7_i64, 8_i64, 9_i64))
  end

  it "reads per-CPU counters like kern.cp_times" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    each = H.cpu_times_each
    cli = sysctl_n("kern.cp_times").split.map(&.to_i64)
    each.size.should eq(cli.size // 5)
    each.size.should be >= H.ncpu
    each.each(&.total.should(be >= 0))
    # counters only grow
    now = H.cpu_times_each
    each.zip(now).each { |a, b| b.total.should be >= a.total }
    # the first CPU's counters are close to the CLI's (ticks at stathz)
    (each[0].idle - cli[4]).abs.should be < 2000
    H.cpu_times.total.should be >= each.sum(&.total)
  end

  it "samples busy CPU as busy" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    sampler = H.cpu
    burn_cpu(500.milliseconds)
    sample = sampler.sample
    states = sample.total
    (states.user + states.nice + states.system + states.interrupt + states.idle).should be_close(100.0, 0.001)
    sample.cpus.size.should eq(H.cpu_times_each.size)
    sample.cpus.each do |cpu|
      (cpu.user + cpu.nice + cpu.system + cpu.interrupt + cpu.idle).should be_close(100.0, 0.001)
    end
    # one spinning thread keeps one CPU busy for the whole interval: at
    # least that CPU's share of the total, and one CPU well above idle (the thread migrates)
    states.busy.should be >= 100.0 / sample.cpus.size * 0.5
    sample.cpus.max_of(&.busy).should be > 20.0
    # the total is the tick-weighted mean of the CPUs, near their plain mean
    (sample.cpus.sum(&.busy) / sample.cpus.size).should be_close(states.busy, 10.0) # ~60 ticks per CPU: coarse
  end

  it "reports percent since the previous call" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    sampler = H.cpu
    burn_cpu(300.milliseconds)
    sampler.sample
    # nothing is measured twice: a call right after covers (almost) no time
    # and still sums to 100 or, with no ticks yet, to 0
    again = sampler.sample.total
    sum = again.user + again.nice + again.system + again.interrupt + again.idle
    (sum.zero? || (sum - 100.0).abs < 0.001).should be_true
  end
end
