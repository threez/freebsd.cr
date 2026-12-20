require "./spec_helper"

private alias PS = FreeBSD::Net::PfSync

private def current(syncdev : String? = nil, peer : FreeBSD::Net::IPAddress? = nil, maxupdates = 128, version = 1500, flags = 1) : PS::Config
  PS::Config.new(syncdev, peer, maxupdates, version, flags)
end

# Packs what `configure_pfsync` would send and reads it back like the
# kernel does (pfsync_nvstatus_to_kstatus).
private def sent(settings : PS::Settings, config : PS::Config, & : FreeBSD::NVList::PullParser ->)
  builder = FreeBSD::NVList::Builder.new
  begin
    settings.to_nvlist(config, builder)
    FreeBSD::Net::NV.pack("test", builder) do |bytes|
      FreeBSD::Net::NV.unpack("test", bytes) { |pull| yield pull }
    end
  ensure
    builder.close
  end
end

describe "FreeBSD::Net::PfSync" do
  it "records settings and keeps the rest of the current configuration" do
    pending!("FreeBSD only") unless FreeBSD::Net::SUPPORTED
    settings = PS::Settings.new
    settings.empty?.should be_true
    settings.maxupd(32)
    settings.defer true
    settings.empty?.should be_false
    sent(settings, current("em1", FreeBSD::Net::IPAddress.parse("10.0.0.2"), maxupdates: 128, flags: 1)) do |pull|
      pull.read_string("syncdev").should eq("em1")
      pull.read_number("maxupdates").should eq(32)
      pull.read_number("flags").should eq(PS::FLAG_OK | PS::FLAG_DEFER)
      pull.read_number("version").should eq(1500)
      pull.read_nvlist("syncpeer").read_number("af").should eq(FreeBSD::Net::AF_INET)
    end
  end

  it "encodes the sync peer as a full sockaddr" do
    pending!("FreeBSD only") unless FreeBSD::Net::SUPPORTED
    settings = PS::Settings.new
    settings.syncpeer("10.0.0.2")
    sent(settings, current) do |pull|
      address = pull.read_nvlist("syncpeer").read_binary("address")
      address.should eq(Bytes[16, 2, 0, 0, 10, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0])
    end

    settings = PS::Settings.new
    settings.syncpeer("ff12::f0")
    sent(settings, current) do |pull|
      nested = pull.read_nvlist("syncpeer")
      nested.read_number("af").should eq(FreeBSD::Net::AF_INET6)
      address = nested.read_binary("address")
      address.size.should eq(28)
      address[0].should eq(28)
      address[1].should eq(28) # AF_INET6
      address[8, 16].should eq(Bytes[0xff, 0x12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xf0])
    end
  end

  it "clears the sync device and peer" do
    pending!("FreeBSD only") unless FreeBSD::Net::SUPPORTED
    settings = PS::Settings.new
    settings.syncdev(nil)
    settings.syncpeer(nil)
    sent(settings, current("em1", FreeBSD::Net::IPAddress.parse("10.0.0.2"))) do |pull|
      pull.exists?("syncdev").should be_false
      # 0.0.0.0: the kernel keeps an old peer unless told, and maps this
      # to its default group.
      nested = pull.read_nvlist("syncpeer")
      nested.read_number("af").should eq(FreeBSD::Net::AF_INET)
      nested.read_binary("address").should eq(Bytes[16, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
    end
  end

  it "turns defer off and picks a version" do
    pending!("FreeBSD only") unless FreeBSD::Net::SUPPORTED
    settings = PS::Settings.new
    settings.defer false
    settings.pfsync_version 1400
    sent(settings, current(flags: 3)) do |pull|
      pull.read_number("flags").should eq(PS::FLAG_OK)
      pull.read_number("version").should eq(1400)
    end
  end

  it "validates settings before touching the kernel" do
    settings = PS::Settings.new
    expect_raises(FreeBSD::Net::InvalidError, /maxupd/) { settings.maxupd(256) }
    expect_raises(FreeBSD::Net::InvalidError, /maxupd/) { settings.maxupd(-1) }
    expect_raises(FreeBSD::Net::InvalidError, /version/) { settings.pfsync_version(1234) }
    expect_raises(FreeBSD::Net::InvalidError, /sync device/) { settings.syncdev("a" * 16) }
    expect_raises(FreeBSD::Net::InvalidError, /host address/) { settings.syncpeer("10.0.0.0/24") }
    expect_raises(FreeBSD::Net::InvalidError) { settings.syncpeer("not an address") }
    settings.empty?.should be_true
    settings.pfsync_version(0)
    settings.maxupd(255)
  end

  it "reads the kernel's configuration reply" do
    pending!("FreeBSD only") unless FreeBSD::Net::SUPPORTED
    builder = FreeBSD::NVList::Builder.new
    begin
      builder.string("syncdev", "em1")
      builder.number("maxupdates", 128_u64)
      builder.number("flags", 3_u64)
      builder.number("version", 1500_u64)
      builder.nvlist("syncpeer") do |child|
        child.number("af", 2_u64)
        child.binary("address", FreeBSD::Net::NV.sockaddr(2, Bytes[224, 0, 0, 240]))
      end
      FreeBSD::Net::NV.pack("test", builder) do |bytes|
        config = FreeBSD::Net::NV.unpack("test", bytes) { |pull| PS::Config.from_nvlist(pull) }
        config.syncdev.should eq("em1")
        config.maxupdates.should eq(128)
        config.version.should eq(1500)
        config.defer?.should be_true
        config.syncpeer.try(&.ip).should eq("224.0.0.240")
        config.multicast?.should be_true
      end
    ensure
      builder.close
    end
  end

  it "reads a reply without a device or a peer" do
    pending!("FreeBSD only") unless FreeBSD::Net::SUPPORTED
    builder = FreeBSD::NVList::Builder.new
    begin
      builder.number("maxupdates", 128_u64)
      builder.number("flags", 1_u64)
      builder.number("version", 1500_u64)
      FreeBSD::Net::NV.pack("test", builder) do |bytes|
        config = FreeBSD::Net::NV.unpack("test", bytes) { |pull| PS::Config.from_nvlist(pull) }
        config.syncdev.should be_nil
        config.syncpeer.should be_nil
        config.defer?.should be_false
        config.multicast?.should be_true
      end
    ensure
      builder.close
    end
  end

  it "tells unicast peers from multicast groups" do
    pending!("FreeBSD only") unless FreeBSD::Net::SUPPORTED
    current(peer: FreeBSD::Net::IPAddress.parse("10.0.0.2")).multicast?.should be_false
    current(peer: FreeBSD::Net::IPAddress.parse("224.0.0.240")).multicast?.should be_true
    current(peer: FreeBSD::Net::IPAddress.parse("ff12::f0")).multicast?.should be_true
    current(peer: FreeBSD::Net::IPAddress.parse("2001:db8::2")).multicast?.should be_false
  end

  it "parses struct pfsyncstats" do
    bytes = Bytes.new(PS::Stats::SIZE)
    (PS::Stats::SIZE // 8).times do |i|
      IO::ByteFormat::SystemEndian.encode((i + 1).to_u64, bytes[i * 8, 8])
    end
    stats = PS::Stats.parse(bytes)
    stats.input_packets.should eq(1)
    stats.bad_auth.should eq(9)
    stats.output_packets.should eq(13)
    stats.output_errors.should eq(16)
    stats.received.size.should eq(17)
    stats.sent.size.should eq(17)
    stats.received("clr").should eq(17)
    stats.received("upd_1500").should eq(33)
    stats.sent("clr").should eq(34)
    stats.sent("upd_1500").should eq(50)
    expect_raises(FreeBSD::Net::InvalidError) { stats.sent("nope") }
    expect_raises(FreeBSD::Net::SystemError) { PS::Stats.parse(Bytes.new(8)) }
    PS::ACTIONS.size.should eq(17)
  end

  it "reads the protocol counters when pfsync is loaded" do
    pending!("FreeBSD only") unless FreeBSD::Net::SUPPORTED
    unless FreeBSD::Sysctl.exists?("net.pfsync.stats")
      expect_raises(FreeBSD::Net::NotFoundError, /not loaded/) { PS.stats }
      next
    end
    PS.stats.received.size.should eq(17)
  end

  it "refuses other interfaces" do
    pending!("FreeBSD only") unless FreeBSD::Net::SUPPORTED
    lo = FreeBSD::Net.interfaces.find(&.name.starts_with?("lo"))
    pending!("no loopback") unless lo
    lo.pfsync?.should be_false
    expect_raises(FreeBSD::Net::InvalidError, /not a pfsync/) { lo.pfsync }
  end
end
