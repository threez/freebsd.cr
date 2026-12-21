require "../spec_helper"
require "../../src/freebsd/services/host"
require "../../src/freebsd/capsicum"
require "../../src/freebsd/privsep"

private alias SH = FreeBSD::Services::Host

# Denied calls are errors; the default error rate would trap the edge.
private def spec_limits
  FreeBSD::Privsep::Limits.new(error_rate: 1000, error_budget: 100_000)
end

private def host_client(server : SH::Server) : SH::Api::Client
  a, b = UNIXSocket.pair(Socket::Type::SEQPACKET)
  FreeBSD::Privsep::Edge.new(b, peer: "client", local: "host", dispatcher: server, limits: spec_limits).start
  SH::Api::Client.new(FreeBSD::Privsep::Edge.new(a, peer: "host", local: "client", limits: spec_limits).start)
end

# Some jails make libmemstat spin forever (vmstat -z included): only ask for
# memory_zones when vmstat finishes.
private def zones_usable? : Bool
  Process.run("/usr/bin/timeout", ["10", "/usr/bin/vmstat", "-z"], output: Process::Redirect::Close, error: Process::Redirect::Close).success?
end

private def all_groups
  SH::Group.values
end

describe "FreeBSD::Services::Host" do
  it_on_capsicum "round-trips empty and non-empty lists and floats through the codec" do
    empty = SH::Items(FreeBSD::Host::CpuTimes).new([] of FreeBSD::Host::CpuTimes)
    bytes = FreeBSD::Privsep::Codec.encode(empty)
    FreeBSD::Privsep::Codec.decode(bytes, SH::Items(FreeBSD::Host::CpuTimes)).items.should be_empty
    two = SH::Items(FreeBSD::Host::CpuTimes).new([FreeBSD::Host::CpuTimes.new(1_i64, 2_i64, 3_i64, 4_i64, 5_i64)] * 2)
    FreeBSD::Privsep::Codec.decode(FreeBSD::Privsep::Codec.encode(two), SH::Items(FreeBSD::Host::CpuTimes)).items.should eq(two.items)
    load = SH::LoadAverage.new(0.52, 1.0 / 3, 12.5)
    FreeBSD::Privsep::Codec.decode(FreeBSD::Privsep::Codec.encode(load), SH::LoadAverage).should eq(load)
  end

  it_on_capsicum "answers every metric group over the edge" do
    client = host_client(SH::Server.new(groups: all_groups, pids: [Process.pid]))
    mem = client.memory
    mem.total.should be > 0
    mem.total.should eq(FreeBSD::Host.memory.total)
    mem.page_size.should eq(FreeBSD::Host.memory.page_size)
    client.swap.total.should eq(FreeBSD::Host.swap[0])
    client.swap_devices.items.size.should eq(FreeBSD::Host.swap_devices.size)
    client.ncpu.should eq(FreeBSD::Host.ncpu)
    each = client.cpu_times_each.items
    each.size.should eq(FreeBSD::Host.ncpu)
    client.cpu_times.total.should be >= each.sum(&.total) // 2
    load = client.load.to_host
    load.one.should be >= 0.0
    load.to_a.size.should eq(3)
    client.uptime.should be > 0
    client.boot_time.to_time.should be < Time.utc
    (client.boot_time.to_time - FreeBSD::Host.boot_time).abs.should be < 2.seconds
    if zones_usable?
      zones = client.memory_zones.items
      zones.should_not be_empty
      zones.map(&.name).should contain("mbuf")
    end
    disks = client.disks(true).items
    disks.size.should eq(FreeBSD::Host.disk_counters.size)
    disks.each do |disk|
      host = disk.to_host
      host.device.should eq("#{disk.name}#{disk.unit}")
    end
  end

  it_on_capsicum "reports process usage for an allowed pid and an allowed uid" do
    by_pid = host_client(SH::Server.new(pids: [Process.pid]))
    info = by_pid.process_usage(Process.pid.to_i32)
    info.pid.should eq(Process.pid)
    info.resident_size.should be > 0
    info.to_host.command.should_not be_empty
    by_uid = host_client(SH::Server.new(uids: [LibC.getuid]))
    by_uid.process_usage(Process.pid.to_i32).pid.should eq(Process.pid)
  end

  it_on_capsicum "denies everything by default" do
    client = host_client(SH::Server.new)
    expect_raises(SH::Api::Denied) { client.memory }
    expect_raises(SH::Api::Denied) { client.load }
    expect_raises(SH::Api::Denied) { client.disks(false) }
    expect_raises(SH::Api::Denied) { client.memory_zones }
    expect_raises(SH::Api::Denied) { client.process_usage(Process.pid.to_i32) }
    ex = expect_raises(SH::Api::Denied) { client.uptime }
    ex.command.should eq("uptime")
  end

  it_on_capsicum "allows only the configured groups" do
    client = host_client(SH::Server.new(groups: [SH::Group::Load, SH::Group::Clock]))
    client.uptime.should be > 0
    client.load.to_host.fifteen.should be >= 0.0
    expect_raises(SH::Api::Denied) { client.memory }
    expect_raises(SH::Api::Denied) { client.ncpu }
    expect_raises(SH::Api::Denied) { client.cpu_times }
    expect_raises(SH::Api::Denied) { client.memory_zones }
  end

  it_on_capsicum "denies process_usage for pids and uids that are not listed, existing or not" do
    client = host_client(SH::Server.new(pids: [Process.pid]))
    expect_raises(SH::Api::Denied) { client.process_usage(1) }
    expect_raises(SH::Api::Denied) { client.process_usage(999_999) }
    other_uid = host_client(SH::Server.new(uids: [LibC.getuid.to_i + 1]))
    expect_raises(SH::Api::Denied) { other_uid.process_usage(Process.pid.to_i32) }
  end

  it_on_capsicum "reports a listed pid that does not exist as NoSuchProcess" do
    client = host_client(SH::Server.new(pids: [999_999]))
    ex = expect_raises(SH::Api::NoSuchProcess) { client.process_usage(999_999) }
    ex.pid.should eq(999_999)
  end

  it_on_capsicum "works in capability mode only for uptime and ncpu (so the service stays outside cap_enter)" do
    in_sandbox_child do
      server = SH::Server.new(groups: all_groups, pids: [Process.pid])
      FreeBSD::Capsicum.sandbox!
      client = host_client(server)
      # hw.ncpu is flagged CAPRD and CLOCK_UPTIME needs no sysctl.
      client.ncpu.should be > 0
      client.uptime.should be > 0
      # Everything else reads sysctls by MIB or through libdevstat, libmemstat,
      # libprocstat, which sysctl(2) refuses in capability mode.
      expect_raises(SH::Api::Unavailable) { client.memory }
      expect_raises(SH::Api::Unavailable) { client.swap }
      expect_raises(SH::Api::Unavailable) { client.cpu_times_each }
      expect_raises(SH::Api::Unavailable) { client.load }
      expect_raises(SH::Api::Unavailable) { client.boot_time }
      expect_raises(SH::Api::Unavailable) { client.disks(true) }
      expect_raises(SH::Api::Unavailable) { client.memory_zones }
      expect_raises(SH::Api::Unavailable) { client.process_usage(Process.pid.to_i32) }
    end
  end
end
