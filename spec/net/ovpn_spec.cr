require "./spec_helper"

private alias Ovpn = FreeBSD::Net::Ovpn

# Builds a request and reads it back as the kernel does.
private def request(& : FreeBSD::NVList::Builder ->) : Nil
  builder = FreeBSD::NVList::Builder.new
  begin
    yield builder
  ensure
    builder.close
  end
end

private def with_request(*, on_pull : FreeBSD::NVList::PullParser ->, & : FreeBSD::NVList::Builder ->) : Nil
  builder = FreeBSD::NVList::Builder.new
  begin
    yield builder
    FreeBSD::Net::NV.pack("test", builder) do |bytes|
      FreeBSD::Net::NV.unpack("test", bytes) { |pull| on_pull.call(pull) }
    end
  ensure
    builder.close
  end
end

# The wire form of a port: stored unchanged in `sin_port`.
private def nbo(port : Int) : UInt64
  FreeBSD::Net::NV.network_order(port.to_u16).to_u64
end

describe "FreeBSD::Net::Ovpn" do
  it "encodes a new peer like openvpn's dco_freebsd.c" do
    pending!("FreeBSD only") unless FreeBSD::Net::SUPPORTED
    with_request(on_pull: ->(pull : FreeBSD::NVList::PullParser) {
      pull.read_number("peerid").should eq(7)
      pull.read_number("fd").should eq(9)
      remote = pull.read_nvlist("remote")
      remote.read_number("af").should eq(FreeBSD::Net::AF_INET)
      remote.read_number("port").should eq(nbo(1194))
      remote.read_binary("address").should eq(Bytes[198, 51, 100, 7])
      local = pull.read_nvlist("local")
      local.read_number("port").should eq(nbo(0))
      local.read_binary("address").should eq(Bytes[192, 0, 2, 1])
      pull.read_binary("vpn_ipv4").should eq(Bytes[10, 8, 0, 2])
      pull.exists?("vpn_ipv6").should be_false
      nil
    }) do |builder|
      Ovpn.peer_nvlist(builder, 7, 9, "198.51.100.7:1194", local: Socket::IPAddress.new("192.0.2.1", 0), vpn_ipv4: "10.8.0.2")
    end
  end

  it "encodes IPv6 peers with the VPN addresses" do
    pending!("FreeBSD only") unless FreeBSD::Net::SUPPORTED
    with_request(on_pull: ->(pull : FreeBSD::NVList::PullParser) {
      remote = pull.read_nvlist("remote")
      remote.read_number("af").should eq(FreeBSD::Net::AF_INET6)
      remote.read_number("port").should eq(nbo(443))
      remote.read_binary("address").size.should eq(16)
      remote.read_binary("address")[15].should eq(7)
      remote.exists?("scopeid").should be_false
      pull.exists?("local").should be_false
      pull.read_binary("vpn_ipv4").should eq(Bytes[10, 8, 0, 2])
      pull.read_binary("vpn_ipv6").size.should eq(16)
      nil
    }) do |builder|
      Ovpn.peer_nvlist(builder, 0, 3, "[2001:db8::7]:443", vpn_ipv4: "10.8.0.2", vpn_ipv6: "fd00::2")
    end
  end

  it "rejects bad peers before calling the kernel" do
    pending!("FreeBSD only") unless FreeBSD::Net::SUPPORTED
    request do |builder|
      expect_raises(FreeBSD::Net::InvalidError, /peer id/) { Ovpn.peer_nvlist(builder, -1, 3, "198.51.100.7:1194") }
      expect_raises(FreeBSD::Net::InvalidError, /peer id/) { Ovpn.peer_nvlist(builder, 1_i64 << 32, 3, "198.51.100.7:1194") }
      expect_raises(FreeBSD::Net::InvalidError, /socket/) { Ovpn.peer_nvlist(builder, 1, -1, "198.51.100.7:1194") }
      expect_raises(FreeBSD::Net::InvalidError, /endpoint/) { Ovpn.peer_nvlist(builder, 1, 3, "no port") }
      expect_raises(FreeBSD::Net::InvalidError, /family/) { Ovpn.peer_nvlist(builder, 1, 3, "198.51.100.7:1194", local: "[2001:db8::1]:0") }
      expect_raises(FreeBSD::Net::InvalidError, /not an IPv4/) { Ovpn.peer_nvlist(builder, 1, 3, "198.51.100.7:1194", vpn_ipv4: "fd00::2") }
      expect_raises(FreeBSD::Net::InvalidError, /not an IPv6/) { Ovpn.peer_nvlist(builder, 1, 3, "198.51.100.7:1194", vpn_ipv6: "10.0.0.1") }
    end
  end

  it "encodes keys" do
    pending!("FreeBSD only") unless FreeBSD::Net::SUPPORTED
    tx = Ovpn::KeyDirection.new(Bytes.new(32, &.to_u8), Bytes[1, 2, 3, 4, 5, 6, 7, 8])
    rx = Ovpn::KeyDirection.new(Bytes.new(32) { |i| (255 - i).to_u8 }, Bytes[8, 7, 6, 5, 4, 3, 2, 1])
    with_request(on_pull: ->(pull : FreeBSD::NVList::PullParser) {
      pull.read_number("slot").should eq(1)
      pull.read_number("keyid").should eq(3)
      pull.read_number("peerid").should eq(7)
      encrypt = pull.read_nvlist("encrypt")
      encrypt.read_string("cipher").should eq("AES-256-GCM")
      encrypt.read_binary("key").should eq(tx.key)
      encrypt.read_binary("iv").should eq(tx.nonce_tail)
      decrypt = pull.read_nvlist("decrypt")
      decrypt.read_binary("key")[0].should eq(255)
      decrypt.read_binary("iv")[0].should eq(8)
      nil
    }) do |builder|
      Ovpn.key_nvlist(builder, 7, Ovpn::KeySlot::Secondary, 3, Ovpn::Cipher::Aes256Gcm, tx, rx)
    end
  end

  it "encodes the cipher none without key material" do
    pending!("FreeBSD only") unless FreeBSD::Net::SUPPORTED
    with_request(on_pull: ->(pull : FreeBSD::NVList::PullParser) {
      pull.read_nvlist("encrypt").read_string("cipher").should eq("none")
      pull.read_nvlist("encrypt").exists?("key").should be_false
      pull.read_nvlist("decrypt").exists?("iv").should be_false
      nil
    }) do |builder|
      none = Ovpn::KeyDirection.none
      Ovpn.key_nvlist(builder, 1, Ovpn::KeySlot::Primary, 0, Ovpn::Cipher::None, none, none)
    end
  end

  it "checks key sizes" do
    pending!("FreeBSD only") unless FreeBSD::Net::SUPPORTED
    good = Ovpn::KeyDirection.new(Bytes.new(16), Bytes.new(8))
    short_iv = Ovpn::KeyDirection.new(Bytes.new(16), Bytes.new(4))
    request do |builder|
      expect_raises(FreeBSD::Net::InvalidError, /AES-256-GCM has 32 bytes/) do
        Ovpn.key_nvlist(builder, 1, Ovpn::KeySlot::Primary, 0, Ovpn::Cipher::Aes256Gcm, good, good)
      end
      expect_raises(FreeBSD::Net::InvalidError, /nonce tail/) do
        Ovpn.key_nvlist(builder, 1, Ovpn::KeySlot::Primary, 0, Ovpn::Cipher::Aes128Gcm, good, short_iv)
      end
      expect_raises(FreeBSD::Net::InvalidError, /key id/) do
        Ovpn.key_nvlist(builder, 1, Ovpn::KeySlot::Primary, 256, Ovpn::Cipher::Aes128Gcm, good, good)
      end
    end
  end

  it "names ciphers like OpenVPN" do
    Ovpn::Cipher.lookup("AES-256-GCM").should eq(Ovpn::Cipher::Aes256Gcm)
    Ovpn::Cipher.lookup(:aes_128_gcm).should eq(Ovpn::Cipher::Aes128Gcm)
    Ovpn::Cipher.lookup("chacha20-poly1305").should eq(Ovpn::Cipher::Chacha20Poly1305)
    Ovpn::Cipher.lookup("none").should eq(Ovpn::Cipher::None)
    Ovpn::Cipher.lookup(Ovpn::Cipher::Aes192Gcm).key_size.should eq(24)
    Ovpn::Cipher.values.map(&.wire_name).should eq(["none", "AES-128-GCM", "AES-192-GCM", "AES-256-GCM", "CHACHA20-POLY1305"])
    expect_raises(FreeBSD::Net::InvalidError, /unsupported cipher/) { Ovpn::Cipher.lookup("AES-256-CBC") }
  end

  it "hides keys and wipes them" do
    direction = Ovpn::KeyDirection.new(Bytes[1, 2, 3], Bytes[4])
    direction.inspect.should_not contain("1")
    direction.inspect.should contain("secret")
    direction.wipe
    direction.key.should eq(Bytes[0, 0, 0])
  end

  it "reads the stats reply" do
    pending!("FreeBSD only") unless FreeBSD::Net::SUPPORTED
    builder = FreeBSD::NVList::Builder.new
    begin
      {"lost_ctrl" => 1, "lost_data" => 2, "nomem_data" => 3, "data" => 4, "ctrl" => 5, "tunnel" => 6, "transport" => 7}.each do |key, value|
        builder.nvlist(key) do |child|
          child.number("in", value.to_u64)
          child.number("out", value.to_u64 * 10)
        end
      end
      FreeBSD::Net::NV.pack("test", builder) do |bytes|
        stats = FreeBSD::Net::NV.unpack("test", bytes) { |pull| Ovpn::Stats.from_nvlist(pull) }
        stats.lost_control.should eq(Ovpn::Counters.new(1, 10))
        stats.no_memory_data.input.should eq(3)
        stats.data.output.should eq(40)
        stats.control.input.should eq(5)
        stats.transport_bytes.output.should eq(70)
      end
    ensure
      builder.close
    end
  end

  it "reads the per-peer stats reply, also without peers" do
    pending!("FreeBSD only") unless FreeBSD::Net::SUPPORTED
    # Same parsing as Device#peer_stats.
    parse = ->(pull : FreeBSD::NVList::PullParser) do
      (pull.read_nvlist_array?("peers") || [] of FreeBSD::NVList::PullParser).map do |entry|
        Ovpn::PeerStats.new(entry.read_number("peerid").to_u32, Ovpn.counters(entry, "packets"), Ovpn.counters(entry, "bytes"))
      end
    end
    empty = FreeBSD::NVList::Builder.new
    begin
      FreeBSD::Net::NV.pack("test", empty) do |bytes|
        FreeBSD::Net::NV.unpack("test", bytes) { |pull| parse.call(pull) }.should be_empty
      end
    ensure
      empty.close
    end
    builder = FreeBSD::NVList::Builder.new
    begin
      builder.nvlist_array("peers", [{1, 5, 600}, {2, 0, 0}]) do |child, (id, packets, bytes)|
        child.number("peerid", id.to_u64)
        child.nvlist("packets") { |inner| inner.number("in", packets.to_u64); inner.number("out", packets.to_u64 + 1) }
        child.nvlist("bytes") { |inner| inner.number("in", bytes.to_u64); inner.number("out", bytes.to_u64 + 1) }
      end
      FreeBSD::Net::NV.pack("test", builder) do |bytes|
        peers = FreeBSD::Net::NV.unpack("test", bytes) { |pull| parse.call(pull) }
        peers.map(&.peer_id).should eq([1, 2])
        peers[0].packets.should eq(Ovpn::Counters.new(5, 6))
        peers[0].bytes.output.should eq(601)
      end
    ensure
      builder.close
    end
  end

  it "reads notifications" do
    pending!("FreeBSD only") unless FreeBSD::Net::SUPPORTED
    builder = FreeBSD::NVList::Builder.new
    begin
      builder.number("peerid", 4_u64)
      builder.number("notification", 0_u64)
      builder.number("del_reason", 1_u64)
      builder.nvlist("packets") { |child| child.number("in", 10_u64); child.number("out", 20_u64) }
      builder.nvlist("bytes") { |child| child.number("in", 1000_u64); child.number("out", 2000_u64) }
      FreeBSD::Net::NV.pack("test", builder) do |bytes|
        event = FreeBSD::Net::NV.unpack("test", bytes) { |pull| Ovpn::Notification.from_nvlist(pull) }
        event.peer_id.should eq(4)
        event.type.should eq(Ovpn::NotificationType::DelPeer)
        event.reason.should eq(Ovpn::DelReason::Timeout)
        event.packets.should eq(Ovpn::Counters.new(10, 20))
        event.bytes.try(&.output).should eq(2000)
        event.address.should be_nil
      end
    ensure
      builder.close
    end

    float = FreeBSD::NVList::Builder.new
    begin
      float.number("peerid", 5_u64)
      float.number("notification", 2_u64)
      float.nvlist("address") do |child|
        child.number("af", 2_u64)
        child.number("port", nbo(4711))
        child.binary("address", Bytes[203, 0, 113, 9])
      end
      FreeBSD::Net::NV.pack("test", float) do |bytes|
        event = FreeBSD::Net::NV.unpack("test", bytes) { |pull| Ovpn::Notification.from_nvlist(pull) }
        event.type.should eq(Ovpn::NotificationType::Float)
        event.reason.should be_nil
        event.address.should eq(Socket::IPAddress.new("203.0.113.9", 4711))
      end
    ensure
      float.close
    end
  end

  it "converts ports to and from network order" do
    FreeBSD::Net::NV.host_order(FreeBSD::Net::NV.network_order(1194_u16)).should eq(1194)
    FreeBSD::Net::NV.network_order(0x04aa_u16).should eq(IO::ByteFormat::SystemEndian == IO::ByteFormat::LittleEndian ? 0xaa04 : 0x04aa)
  end

  it "refuses other interfaces" do
    pending!("FreeBSD only") unless FreeBSD::Net::SUPPORTED
    lo = FreeBSD::Net.interfaces.find(&.name.starts_with?("lo"))
    pending!("no loopback") unless lo
    lo.ovpn?.should be_false
    expect_raises(FreeBSD::Net::InvalidError, /not an ovpn/) { lo.ovpn }
  end

  it "reports a missing interface or privilege" do
    pending!("FreeBSD only") unless FreeBSD::Net::SUPPORTED
    pending!("running as root") if NET_ROOT
    lo = FreeBSD::Net.interfaces.find(&.name.starts_with?("lo"))
    pending!("no loopback") unless lo
    # Not an ovpn interface: the kernel refuses before anything is read.
    expect_raises(FreeBSD::Net::Error) { Ovpn::Device.new(lo.name).stats }
    expect_raises(FreeBSD::Net::Error) { Ovpn::Device.new("ovpnnone99").stats }
  end
end
