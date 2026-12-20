require "./spec_helper"

private alias H = FreeBSD::Host

macro freebsd_only
  {% unless flag?(:freebsd) %}
    pending!("FreeBSD only")
  {% end %}
end

describe FreeBSD::Host do
  it "reports the CPU count and boot time like sysctl" do
    freebsd_only
    H.ncpu.should eq(sysctl_n("hw.ncpu").to_i)
    H.ncpu.should be > 0
    # kern.boottime prints "{ sec = 123, usec = 456 } <date>"
    sec = sysctl_n("kern.boottime").match!(/sec = (\d+)/)[1].to_i64
    H.boot_time.to_unix.should eq(sec)
  end

  it "reports the uptime consistent with the boot time" do
    freebsd_only
    uptime = H.uptime
    uptime.should be > 0.seconds
    # boottime + uptime is now, give or take clock adjustments
    ((H.boot_time + uptime) - Time.utc).abs.should be < 60.seconds
    a = H.uptime
    sleep 20.milliseconds
    (H.uptime - a).should be >= 15.milliseconds
  end

  it "reports the load averages like sysctl vm.loadavg" do
    freebsd_only
    load = H.load
    load.to_a.each(&.should(be >= 0.0))
    # "{ 0.56 0.84 0.63 }"
    cli = sysctl_n("vm.loadavg").scan(/\d+\.\d+/).map(&.[0].to_f)
    cli.size.should eq(3)
    load.to_a.zip(cli).each { |mine, theirs| (mine - theirs).abs.should be < 1.0 }
    (H.load.one - FreeBSD::Sysctl.loadavg[0]).abs.should be < 1.0
  end

  describe ".memory" do
    it "agrees with the vm sysctls" do
      freebsd_only
      mem = H.memory
      page = sysctl_n("hw.pagesize").to_u64
      mem.page_size.should eq(page)
      mem.total.should eq(sysctl_n("hw.physmem").to_u64)
      mem.total.should be > 0
      # live counters drift between the two reads: allow 64 MiB
      slack = 64_u64 * 1_048_576
      {"free" => mem.free, "active" => mem.active, "inactive" => mem.inactive,
       "laundry" => mem.laundry, "wire" => mem.wired}.each do |name, bytes|
        cli = sysctl_n("vm.stats.vm.v_#{name}_count").to_u64 * page
        (bytes.to_i64 - cli.to_i64).abs.should be < slack, "#{name}: #{bytes} vs #{cli}"
        (bytes % page).should eq(0)
      end
    end

    it "is internally consistent" do
      freebsd_only
      mem = H.memory
      mem.free.should be <= mem.total
      mem.available.should eq(mem.free + mem.inactive)
      mem.used.should eq(mem.total - mem.available)
      mem.used_percent.should be >= 0.0
      mem.used_percent.should be <= 100.0
      mem.swap_used.should be <= mem.swap_total
      mem.swap_free.should eq(mem.swap_total - mem.swap_used)
    end

    it "reads swap like swapinfo" do
      freebsd_only
      total, used = H.swap
      total.should eq(sysctl_n("vm.swap_total").to_u64)
      # swapinfo -k prints the "Total" row only with several devices; sum
      # the device rows ourselves: Device 1K-blocks Used Avail Capacity
      rows = host_cmd("/usr/sbin/swapinfo", ["-k"]).lines.skip(1).reject(&.starts_with?("Total"))
      cli_used = rows.sum { |line| line.split[2]?.try(&.to_u64) || 0_u64 } * 1024
      (used.to_i64 - cli_used.to_i64).abs.should be < 16_i64 * 1_048_576
    end

    it "computes the derived figures" do
      mem = H::Memory.new(total: 1000_u64, page_size: 4096_u64, free: 100_u64, active: 300_u64,
        inactive: 150_u64, laundry: 0_u64, wired: 400_u64, swap_total: 200_u64, swap_used: 50_u64)
      mem.available.should eq(250)
      mem.used.should eq(750)
      mem.used_percent.should eq(75.0)
      mem.swap_free.should eq(150)
      mem.swap_used_percent.should eq(25.0)
      H::Memory.new(1000_u64, 4096_u64, 0_u64, 0_u64, 0_u64, 0_u64, 0_u64, 0_u64, 0_u64).swap_used_percent.should eq(0.0)
    end
  end
end
