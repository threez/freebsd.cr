require "./spec_helper"

private alias H = FreeBSD::Host

private def counters(**overrides) : H::DiskCounters
  values = {
    name: "ada", unit: 0, block_size: 512_u32, type_flags: 0x020,
    bytes_read: 0_u64, bytes_written: 0_u64, bytes_freed: 0_u64,
    reads: 0_u64, writes: 0_u64, frees: 0_u64, others: 0_u64,
    read_seconds: 0.0, write_seconds: 0.0, free_seconds: 0.0, other_seconds: 0.0,
    busy_seconds: 0.0, queue_length: 0,
  }.merge(overrides)
  H::DiskCounters.new(**values)
end

# `iostat -x -I -d` rows: device => {reads, writes, KB read, KB written}.
private def iostat_totals : Hash(String, Tuple(Float64, Float64, Float64, Float64))
  rows = {} of String => Tuple(Float64, Float64, Float64, Float64)
  host_cmd("/usr/sbin/iostat", ["-x", "-I", "-d", "-n", "100"]).each_line do |line|
    cols = line.split
    next unless cols.size >= 5 && cols[1].to_f?
    rows[cols[0]] = {cols[1].to_f, cols[2].to_f, cols[3].to_f, cols[4].to_f}
  end
  rows
end

describe "FreeBSD::Host disks" do
  it "computes rates, latency and busy share between two readings" do
    before = counters(bytes_read: 1_000_u64, reads: 10_u64, read_seconds: 0.1,
      writes: 5_u64, write_seconds: 0.05, busy_seconds: 1.0)
    now = counters(bytes_read: 1_000_u64 + 2_000_000, bytes_written: 4_000_000_u64,
      reads: 10_u64 + 100, read_seconds: 0.1 + 0.5,
      writes: 5_u64 + 50, write_seconds: 0.05 + 0.5,
      frees: 4_u64, free_seconds: 0.004, others: 6_u64, other_seconds: 0.006,
      busy_seconds: 1.5, queue_length: 3)
    usage = H::DiskUsage.between(before, now, 2.0)
    usage.device.should eq("ada0")
    usage.interval.should eq(2.seconds)
    usage.read_bytes_per_sec.should eq(1_000_000.0)
    usage.write_bytes_per_sec.should eq(2_000_000.0)
    usage.free_bytes_per_sec.should eq(0.0)
    usage.bytes_per_sec.should eq(3_000_000.0)
    usage.reads_per_sec.should eq(50.0)
    usage.writes_per_sec.should eq(25.0)
    usage.frees_per_sec.should eq(2.0)
    usage.others_per_sec.should eq(3.0)
    usage.ops_per_sec.should eq(80.0)
    usage.read_latency_ms.should be_close(5.0, 1e-9)
    usage.write_latency_ms.should be_close(10.0, 1e-9)
    usage.free_latency_ms.should be_close(1.0, 1e-9)
    usage.other_latency_ms.should be_close(1.0, 1e-9)
    # (0.5 + 0.5 + 0.004 + 0.006) s over 100 + 50 + 4 + 6 = 160 operations
    usage.latency_ms.should be_close(1010.0 / 160, 1e-9)
    usage.busy_percent.should be_close(25.0, 1e-9)
    usage.queue_length.should eq(3)
  end

  it "reads zeros for an idle interval and ignores counters going backwards" do
    idle = counters(bytes_read: 5_u64, reads: 1_u64, busy_seconds: 2.0)
    usage = H::DiskUsage.between(idle, idle, 1.0)
    usage.ops_per_sec.should eq(0.0)
    usage.latency_ms.should eq(0.0)
    usage.busy_percent.should eq(0.0)
    reset = counters
    after_reset = H::DiskUsage.between(idle, reset, 1.0)
    after_reset.read_bytes_per_sec.should eq(0.0)
    after_reset.busy_percent.should eq(0.0)
    H::DiskUsage.between(idle, idle, 0.0).reads_per_sec.should eq(0.0)
  end

  it "caps the busy share at 100" do
    usage = H::DiskUsage.between(counters, counters(busy_seconds: 1.2), 1.0)
    usage.busy_percent.should eq(100.0)
  end

  it "classifies devices" do
    counters(name: "ada", type_flags: 0x020).interface.should eq(:ide)
    counters(name: "da", type_flags: 0x010).interface.should eq(:scsi)
    counters(name: "nda", type_flags: 0x040).interface.should eq(:nvme)
    counters(name: "md", type_flags: 0x030).interface.should eq(:other)
    counters(name: "pass", type_flags: 0x120).passthrough?.should be_true
    counters(name: "pass", type_flags: 0x120).interface.should eq(:ide)
    counters.passthrough?.should be_false
  end

  it "sums operations and bytes" do
    c = counters(bytes_read: 1_u64, bytes_written: 2_u64, bytes_freed: 4_u64,
      reads: 1_u64, writes: 2_u64, frees: 4_u64, others: 8_u64)
    c.bytes.should eq(7)
    c.operations.should eq(15)
  end

  it "matches the layout of struct devstat" do
    {% unless flag?(:freebsd) && flag?(:bits64) %}
      pending!("FreeBSD LP64 only")
    {% end %}
    {% if flag?(:freebsd) %}
      sizeof(LibHostStat::Devstat).should eq(288)
      sizeof(LibHostStat::Bintime).should eq(16)
      sizeof(LibHostStat::KvmSwap).should eq(52)
    {% end %}
  end

  it "reads the counters iostat(8) shows" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    before = H.disk_counters
    totals = iostat_totals
    after = H.disk_counters
    before.empty?.should be_false
    after.map(&.device).should eq(before.map(&.device))
    before.each_with_index do |first, i|
      last = after[i]
      row = totals[first.device]?
      row.should_not be_nil
      reads, writes, kb_read, kb_written = row.not_nil!
      # iostat reads between the two snapshots; it prints KB with one digit
      reads.should be >= first.reads
      reads.should be <= last.reads
      writes.should be >= first.writes
      writes.should be <= last.writes
      kb_read.should be >= first.bytes_read / 1024.0 - 0.1
      kb_read.should be <= last.bytes_read / 1024.0 + 0.1
      kb_written.should be >= first.bytes_written / 1024.0 - 0.1
      kb_written.should be <= last.bytes_written / 1024.0 + 0.1
      first.busy_seconds.should be <= last.busy_seconds
      # virtual disks may report no block size
      first.block_size.should be >= 0
    end
  end

  it "can leave out pass-through nodes" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    H.disk_counters(passthrough: false).none?(&.passthrough?).should be_true
    all = H.disk_counters
    all.select { |c| !c.passthrough? }.map(&.device).should eq(H.disk_counters(passthrough: false).map(&.device))
  end

  it "samples rates between calls" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    disks = H.disks
    path = File.tempname("freebsd-cr-disk")
    begin
      File.open(path, "w") do |file|
        file.write(Bytes.new(4 * 1024 * 1024, 0x61_u8))
        file.flush
        file.fsync
      end
      sleep 300.milliseconds
      usage = disks.sample
      usage.empty?.should be_false
      usage.each do |disk|
        disk.interval.should be > 200.milliseconds
        disk.busy_percent.should be >= 0.0
        disk.busy_percent.should be <= 100.0
        disk.bytes_per_sec.should be >= 0.0
        disk.latency_ms.should be >= 0.0
        disk.queue_length.should be >= 0
      end
      # an immediate second sample covers a short interval
      disks.sample.each(&.interval.should(be < 10.seconds))
    ensure
      File.delete?(path)
    end
  end

  it "sees the writes of a synced file" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    before = H.disk_counters(passthrough: false).sum(&.bytes_written)
    path = File.tempname("freebsd-cr-disk")
    begin
      File.open(path, "w") do |file|
        file.write(Bytes.new(2 * 1024 * 1024, 0x61_u8))
        file.flush
        file.fsync
      end
    ensure
      File.delete?(path)
    end
    after = H.disk_counters(passthrough: false).sum(&.bytes_written)
    after.should be >= before
    # tmpfs or a lazily writing filesystem may not hit the disk at once
    pending!("no disk write seen (tmpfs?)") if after == before
  end
end
