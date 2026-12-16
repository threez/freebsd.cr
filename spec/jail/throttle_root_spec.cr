require "./spec_helper"

private alias Throttle = FreeBSD::Jail::Throttle

private def require_throttle_root : Nil
  pending!("requires root") unless JAIL_ROOT
  Process.run("/sbin/kldload", ["-n", "pf"])
  Process.run("/sbin/kldload", ["-n", "dummynet"])
  pending!("dummynet.ko did not load") unless FreeBSD::Dummynet.available?
end

# A vnet jail with one epair, its host side up with 192.0.2.1/24.
private def with_vnet_jail(tag : String, &)
  host_side, jail_side = FreeBSD::Net.epair
  host_side.update { address "192.0.2.1/24"; up }
  spec = FreeBSD::Jail.spec(test_jail_name(tag)) do
    path "/"
    vnet_interface jail_side do
      address "192.0.2.2/24"
      up
    end
  end
  begin
    FreeBSD::Jail.with(spec) do |jail|
      yield jail, host_side
      nil
    end
  ensure
    Throttle.remove(spec.name.not_nil!) rescue nil
    host_side.destroy rescue nil
  end
end

describe "FreeBSD::Jail throttle (root)" do
  it "throttles a vnet jail on the host side of its epair and removes it again" do
    require_throttle_root
    with_vnet_jail("thr_vnet") do |jail, host_side|
      throttle = jail.throttle(download: 20_000_000, upload: 5_000_000, delay: 10.milliseconds,
        cpu: 50, write_bps: "10m", check_pf: false)
      throttle.jail.should eq(jail.name)
      throttle.anchor.should eq("throttle/#{jail.name}")
      down = throttle.download.not_nil!
      up = throttle.upload.not_nil!
      down.bandwidth.should eq(20_000_000)
      up.bandwidth.should eq(5_000_000)
      down.delay.should eq(10.milliseconds)
      Throttle::PIPES.should contain(down.number)
      throttle.rules.map(&.interface).should eq([host_side.name, host_side.name])
      throttle.rules.map(&.dummynet).should eq([
        FreeBSD::PF::DummynetTarget.pipe(up.number.to_u16, down.number.to_u16),
        FreeBSD::PF::DummynetTarget.pipe(down.number.to_u16, up.number.to_u16),
      ])
      if FreeBSD::Rctl.enabled?
        throttle.limits.map(&.to_s).sort!.should eq([
          "jail:#{jail.name}:pcpu:deny=50",
          "jail:#{jail.name}:writebps:throttle=10485760",
        ])
      end

      # Again: the same pipes with the new settings; limits not given go.
      again = jail.throttle(download: 1_000_000, check_pf: false)
      again.download.not_nil!.number.should eq(down.number)
      again.download.not_nil!.bandwidth.should eq(1_000_000)
      again.upload.not_nil!.bandwidth.should eq(0)
      again.limits.should be_empty
      jail.throttle?.not_nil!.download.not_nil!.bandwidth.should eq(1_000_000)

      jail.unthrottle
      jail.throttle?.should be_nil
      FreeBSD::Dummynet.pipe?(down.number).should be_nil
      FreeBSD::Dummynet.pipe?(up.number).should be_nil
    end
  end

  it "throttles a jail without vnet by its addresses" do
    require_throttle_root
    with_test_jail("thr_ip", {"ip4.addr" => "192.0.2.77"}) do |jail|
      throttle = jail.throttle(upload: 2_000_000, check_pf: false)
      throttle.rules.size.should eq(2)
      throttle.rules.map(&.direction).should eq([FreeBSD::PF::Direction::Out, FreeBSD::PF::Direction::In])
      throttle.rules.first.from.to_s.should eq("192.0.2.77")
      throttle.rules.last.to.to_s.should eq("192.0.2.77")
      throttle.upload.not_nil!.bandwidth.should eq(2_000_000)
      jail.unthrottle
      jail.throttle?.should be_nil
    ensure
      Throttle.remove(jail.name) rescue nil
    end
  end

  it "refuses a jail that shares the host's addresses" do
    require_throttle_root
    with_test_jail("thr_inherit", {"ip4" => "inherit"}) do |jail|
      expect_raises(ArgumentError, /no addresses of its own/) { jail.throttle(download: 1_000_000, check_pf: false) }
    end
  end

  it "checks that pf evaluates the throttle anchors" do
    require_throttle_root
    pending!("pf runs with a main rule set that may call the anchor") if Throttle.pf_ready?
    with_test_jail("thr_check", {"ip4.addr" => "192.0.2.78"}) do |jail|
      expect_raises(FreeBSD::Jail::ThrottleError, /anchor "throttle\/\*"/) { jail.throttle(download: 1_000_000) }
      jail.throttle?.should be_nil
    end
  end

  it "finds and removes the throttle of a jail that is gone" do
    require_throttle_root
    name = ""
    with_test_jail("thr_gone", {"ip4.addr" => "192.0.2.79"}) do |jail|
      name = jail.name
      jail.throttle(download: 3_000_000, check_pf: false)
    end
    begin
      leftover = Throttle.all.find! { |throttle| throttle.jail == name }
      leftover.download.not_nil!.bandwidth.should eq(3_000_000)
      Throttle.remove(name)
      Throttle.find(name).should be_nil
      FreeBSD::Dummynet.pipe?(leftover.download.not_nil!.number).should be_nil
    ensure
      Throttle.remove(name) rescue nil
    end
  end
end
