require "./spec_helper"

private alias H = FreeBSD::Host

private record VmstatZone, name : String, size : UInt64, limit : UInt64, used : UInt64, free : UInt64, requests : UInt64, failures : UInt64, sleeps : UInt64

# `vmstat -z` rows, or nil when it does not finish in time. Some jails make
# libmemstat spin forever (vmstat -z included), so the live specs ask first.
private def vmstat_zones : Array(VmstatZone)?
  output = IO::Memory.new
  status = Process.run("/usr/bin/timeout", ["10", "/usr/bin/vmstat", "-z"], output: output, error: Process::Redirect::Close)
  return unless status.success?
  zones = [] of VmstatZone
  output.to_s.each_line do |line|
    next unless match = line.match(/^(.+?):\s+(\d+),\s*(\d+),\s*(\d+),\s*(\d+),\s*(\d+),\s*(\d+),\s*(\d+)/)
    zones << VmstatZone.new(match[1].strip, match[2].to_u64, match[3].to_u64, match[4].to_u64,
      match[5].to_u64, match[6].to_u64, match[7].to_u64, match[8].to_u64)
  end
  zones
end

describe "FreeBSD::Host memory zones" do
  it "derives sizes from the item counts" do
    zone = H::MemZone.new("mbuf", 256_u64, 0_u64, 100_u64, 20_u64, 5000_u64, 1_u64, 2_u64, 3_u64)
    zone.items.should eq(120)
    zone.used_bytes.should eq(25_600)
    zone.free_bytes.should eq(5_120)
    zone.total_bytes.should eq(30_720)
  end

  it "reads the zones vmstat -z shows" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    expected = vmstat_zones
    pending!("vmstat -z does not finish here (libmemstat hangs in this environment)") unless expected
    zones = H.memory_zones
    zones.empty?.should be_false
    zones.map(&.name).uniq!.size.should be > 50
    by_name = zones.to_h { |zone| {zone.name, zone} }
    # Some names exist more than once (pf has its zones per vnet): their counters
    # and limits are ambiguous. In either list, a vnet may have gone in between.
    repeated = {zones.map(&.name), expected.map(&.name)}.flat_map(&.tally.select { |_, n| n > 1 }.keys)
    matched = 0
    expected.each do |row|
      zone = by_name[row.name]?
      next unless zone # a zone created or destroyed in between
      matched += 1
      zone.size.should eq(row.size)
      next if repeated.includes?(row.name)
      zone.limit.should eq(row.limit)
      # counters only grow
      zone.requests.should be >= row.requests
      zone.failures.should be >= row.failures
      zone.sleeps.should be >= row.sleeps
    end
    matched.should be > (expected.size * 9 // 10)
  end

  it "finds a zone by name" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    pending!("libmemstat does not finish here") unless vmstat_zones
    zone = H.memory_zone?("mbuf") || H.memory_zone?("VNODE")
    zone.should_not be_nil
    zone.not_nil!.size.should be > 0
    zone.not_nil!.requests.should be > 0
    H.memory_zone?("no such zone").should be_nil
  end
end
