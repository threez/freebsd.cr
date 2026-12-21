require "./spec_helper"

private alias H = FreeBSD::Host

describe "FreeBSD::Host swap devices" do
  it "derives free and percent" do
    device = H::SwapDevice.new("/dev/ada0p3", 1000_u64, 250_u64)
    device.free.should eq(750)
    device.used_percent.should eq(25.0)
    H::SwapDevice.new("/dev/x", 0_u64, 0_u64).used_percent.should eq(0.0)
    H::SwapDevice.new("/dev/x", 10_u64, 20_u64).free.should eq(0)
  end

  it "lists the devices swapinfo(8) shows" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    devices = H.swap_devices
    rows = host_cmd("/usr/sbin/swapinfo", ["-k"]).lines.skip(1).map(&.split).reject { |cols| cols.empty? || cols[0] == "Total" }
    devices.map(&.name).should eq(rows.map(&.[0]))
    devices.each_with_index do |device, i|
      device.total.should eq(rows[i][1].to_u64 * 1024)
      # swapinfo prints used as it was a moment ago; both are page multiples
      (device.used % 4096).should eq(0)
      device.used.should be <= device.total
    end
  end

  it "agrees with the total of Host.swap" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    total, _used = H.swap
    H.swap_devices.sum(&.total).should eq(total)
  end
end
