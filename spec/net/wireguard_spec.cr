require "./spec_helper"

private alias WG = FreeBSD::Net::WireGuard

# RFC 7748 section 6.1.
private ALICE_PRIVATE = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"
private ALICE_PUBLIC  = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
private BOB_PRIVATE   = "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"
private BOB_PUBLIC    = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"

private def key(hex : String, secret = false) : WG::Key
  WG::Key.new(hex.hexbytes, secret)
end

# What the kernel's SIOCGWG reply looks like (wgc_get in if_wg.c).
private def kernel_reply(& : FreeBSD::NVList::PullParser ->)
  endpoint = WG.sockaddr(Socket::IPAddress.new("198.51.100.7", 51820))
  handshake = IO::Memory.new
  handshake.write_bytes(1_700_000_000_i64, IO::ByteFormat::SystemEndian)
  handshake.write_bytes(500_i64, IO::ByteFormat::SystemEndian)
  builder = FreeBSD::NVList::Builder.new
  builder.number("listen-port", 51820_u64)
  builder.number("user-cookie", 0x2a_u64)
  builder.binary("public-key", key(ALICE_PUBLIC).to_slice)
  builder.binary("private-key", key(ALICE_PRIVATE).to_slice)
  builder.nvlist_array("peers", [BOB_PUBLIC, ALICE_PUBLIC]) do |peer, public|
    peer.binary("public-key", key(public).to_slice)
    peer.binary("preshared-key", Bytes.new(32))
    if public == BOB_PUBLIC
      peer.binary("endpoint", endpoint)
      peer.binary("last-handshake-time", handshake.to_slice)
      peer.number("persistent-keepalive-interval", 25_u64)
      peer.number("rx-bytes", 92_u64)
      peer.number("tx-bytes", 148_u64)
      peer.nvlist_array("allowed-ips", [{"ipv4", Bytes[10, 0, 0, 2], 32}, {"ipv6", Bytes.new(16).tap { |bytes| bytes[0] = 0xfd_u8 }, 64}]) do |entry, (kind, bytes, cidr)|
        entry.binary(kind, bytes)
        entry.number("cidr", cidr.to_u64)
      end
    else
      peer.binary("last-handshake-time", Bytes.new(16))
    end
  end
  begin
    yield FreeBSD::NVList::PullParser.new(builder.to_unsafe)
  ensure
    builder.close
  end
end

describe FreeBSD::Net::WireGuard do
  describe WG::Key do
    it "derives public keys (RFC 7748 test vectors)" do
      key(ALICE_PRIVATE, true).public_key.bytes.to_slice.hexstring.should eq(ALICE_PUBLIC)
      key(BOB_PRIVATE, true).public_key.bytes.to_slice.hexstring.should eq(BOB_PUBLIC)
    end

    it "generates clamped private keys that wg(8) agrees with" do
      private_key = WG::Key.generate
      private_key.secret?.should be_true
      private_key.bytes[0].should eq(private_key.bytes[0] & 248)
      (private_key.bytes[31] & 0xc0).should eq(0x40)
      WG::Key.generate.should_not eq(private_key)
      if File::Info.executable?("/usr/bin/wg")
        output = IO::Memory.new
        Process.run("/usr/bin/wg", ["pubkey"], input: IO::Memory.new(private_key.to_s), output: output).success?.should be_true
        output.to_s.strip.should eq(private_key.public_key.to_s)
      end
      WG::Key.generate_preshared.secret?.should be_true
    end

    it "parses and prints base64" do
      text = key(BOB_PUBLIC).to_s
      text.size.should eq(44)
      WG::Key.parse(text).should eq(key(BOB_PUBLIC))
      WG::Key.parse(" #{text}\n").should eq(key(BOB_PUBLIC))
      key(BOB_PUBLIC).inspect.should contain(text)
      key(BOB_PRIVATE, true).inspect.should_not contain(key(BOB_PRIVATE).to_s)
      WG::Key.new(Bytes.new(32)).zero?.should be_true
      expect_raises(FreeBSD::Net::InvalidError, /invalid WireGuard key/) { WG::Key.parse("abc") }
      expect_raises(FreeBSD::Net::InvalidError, /invalid WireGuard key/) { WG::Key.parse("!" * 43 + "=") }
      expect_raises(FreeBSD::Net::InvalidError, /32 bytes/) { WG::Key.new(Bytes.new(31)) }
    end
  end

  it "parses endpoints" do
    WG.parse_endpoint("198.51.100.7:51820").should eq(Socket::IPAddress.new("198.51.100.7", 51820))
    WG.parse_endpoint("[2001:db8::7]:51820").should eq(Socket::IPAddress.new("2001:db8::7", 51820))
    WG.parse_endpoint("localhost:51820").port.should eq(51820)
    expect_raises(FreeBSD::Net::InvalidError, /host:port/) { WG.parse_endpoint("198.51.100.7") }
    expect_raises(FreeBSD::Net::InvalidError, /host:port/) { WG.parse_endpoint("198.51.100.7:70000") }
    WG.endpoint_from(WG.sockaddr(Socket::IPAddress.new("2001:db8::7", 1))).should eq(Socket::IPAddress.new("2001:db8::7", 1))
    WG.sockaddr(Socket::IPAddress.new("192.0.2.1", 1))[0].should eq(16) # sa_len set
  end

  it "decodes the kernel's configuration" do
    kernel_reply do |pull|
      config = WG::Config.from_nvlist(pull)
      config.listen_port.should eq(51820)
      config.fwmark.should eq(0x2a)
      config.public_key.should eq(key(ALICE_PUBLIC))
      config.private_key.try(&.secret?).should be_true
      config.peers.size.should eq(2)
      bob = config.peer?(key(BOB_PUBLIC).to_s).not_nil!
      bob.endpoint.should eq(Socket::IPAddress.new("198.51.100.7", 51820))
      bob.allowed_ips.map(&.to_s).should eq(["10.0.0.2/32", "fd00::/64"])
      bob.persistent_keepalive.should eq(25)
      bob.last_handshake.should eq(Time.unix(1_700_000_000) + 500.nanoseconds)
      bob.connected?.should be_true
      bob.rx_bytes.should eq(92)
      bob.tx_bytes.should eq(148)
      other = config.peer?(key(ALICE_PUBLIC)).not_nil!
      other.connected?.should be_false
      other.endpoint.should be_nil
      other.allowed_ips.should be_empty
      config.peer?(WG::Key.generate.public_key).should be_nil

      config.to_conf.should eq(<<-CONF)
        [Interface]
        ListenPort = 51820
        FwMark = 0x2a
        PrivateKey = #{key(ALICE_PRIVATE)}

        [Peer]
        PublicKey = #{key(BOB_PUBLIC)}
        AllowedIPs = 10.0.0.2/32, fd00::/64
        Endpoint = 198.51.100.7:51820
        PersistentKeepalive = 25

        [Peer]
        PublicKey = #{key(ALICE_PUBLIC)}

        CONF
    end
  end

  describe WG::Settings do
    it "encodes the DSL as if_wg's nvlist" do
      settings = WG::Settings.new
      settings.empty?.should be_true
      settings.private_key key(ALICE_PRIVATE)
      settings.listen_port 51820
      settings.fwmark 7
      settings.replace_peers
      settings.peer key(BOB_PUBLIC).to_s, endpoint: "[2001:db8::7]:51820", allowed_ips: ["10.0.0.2/32"],
        keepalive: 25, preshared_key: key(BOB_PRIVATE)
      settings.peer key(ALICE_PUBLIC), allowed_ips: ["10.0.0.3/32"], replace_allowed_ips: false
      settings.remove_peer key(BOB_PRIVATE).to_s
      settings.empty?.should be_false

      builder = FreeBSD::NVList::Builder.new
      begin
        settings.to_nvlist(builder)
        pull = FreeBSD::NVList::PullParser.new(builder.to_unsafe)
        pull.read_binary("private-key").should eq(key(ALICE_PRIVATE).to_slice)
        pull.read_number("listen-port").should eq(51820)
        pull.read_number("user-cookie").should eq(7)
        pull.read_bool("replace-peers").should be_true
        peers = pull.read_nvlist_array("peers")
        peers.size.should eq(3)
        peers[0].read_binary("public-key").should eq(key(BOB_PUBLIC).to_slice)
        peers[0].read_binary("preshared-key").should eq(key(BOB_PRIVATE).to_slice)
        peers[0].read_number("persistent-keepalive-interval").should eq(25)
        peers[0].read_bool("replace-allowedips").should be_true
        WG.endpoint_from(peers[0].read_binary("endpoint")).should eq(Socket::IPAddress.new("2001:db8::7", 51820))
        ips = peers[0].read_nvlist_array("allowed-ips")
        ips[0].read_binary("ipv4").should eq(Bytes[10, 0, 0, 2])
        ips[0].read_number("cidr").should eq(32)
        peers[1].exists?("replace-allowedips").should be_false
        peers[1].exists?("endpoint").should be_false
        peers[2].read_bool("remove").should be_true
        peers[2].keys.should eq(["public-key", "remove"])
      ensure
        builder.close
      end
    end

    it "validates values" do
      settings = WG::Settings.new
      expect_raises(FreeBSD::Net::InvalidError, /listen port/) { settings.listen_port 65536 }
      expect_raises(FreeBSD::Net::InvalidError, /fwmark/) { settings.fwmark -1 }
      expect_raises(FreeBSD::Net::InvalidError, /keepalive/) { settings.peer key(BOB_PUBLIC), keepalive: 70000 }
      expect_raises(FreeBSD::Net::InvalidError, /invalid address/) { settings.peer key(BOB_PUBLIC), allowed_ips: ["10.0.0.300/32"] }
      expect_raises(FreeBSD::Net::InvalidError, /invalid WireGuard key/) { settings.private_key "nope" }
      settings.empty?.should be_true
    end

    it "reads wg(8) and wg-quick(8) configuration files" do
      settings = WG::Settings.parse(<<-CONF)
        # a comment
        [Interface]
        PrivateKey = #{key(ALICE_PRIVATE)}
        ListenPort = 51820
        FwMark = 0x10
        Address = 10.0.0.1/24, fd00::1/64
        MTU = 1420

        [Peer]
        PublicKey = #{key(BOB_PUBLIC)}  # bob
        AllowedIPs = 10.0.0.2/32,fd00::2/128
        Endpoint = 198.51.100.7:51820
        PersistentKeepalive = off
        CONF
      settings.private_key.should eq(key(ALICE_PRIVATE))
      settings.listen_port.should eq(51820)
      settings.fwmark.should eq(16)
      settings.replace_peers?.should be_true
      settings.addresses.map(&.to_s).should eq(["10.0.0.1/24", "fd00::1/64"])
      settings.mtu.should eq(1420)
      peer = settings.peers.first
      peer.public_key.should eq(key(BOB_PUBLIC))
      peer.allowed_ips.try(&.map(&.to_s)).should eq(["10.0.0.2/32", "fd00::2/128"])
      peer.endpoint.should eq(Socket::IPAddress.new("198.51.100.7", 51820))
      peer.keepalive.should eq(0)

      added = WG::Settings.parse("[Peer]\nPublicKey = #{key(BOB_PUBLIC)}\n", replace: false)
      added.replace_peers?.should be_false
      added.peers.first.allowed_ips.should eq([] of FreeBSD::Net::IPAddress)

      path = File.tempname("crwg", ".conf")
      File.write(path, "[Interface]\nListenPort = 1\n")
      begin
        WG::Settings.load(path).listen_port.should eq(1)
      ensure
        File.delete(path)
      end
    end

    it "rejects bad configuration files with the line number" do
      {
        "ListenPort = 1"                                  => /line 1: ListenPort outside a section/i,
        "[Interface]\nDNS = 192.0.2.53"                   => /line 2: wg-quick's dns is not supported/,
        "[Interface]\nPostUp = rm -rf /"                  => /wg-quick's postup/,
        "[Interface]\nColor = blue"                       => /unknown interface key color/,
        "[Interface]\nListenPort = many"                  => /line 2: invalid number "many"/,
        "[Interface]\nListenPort = 99999"                 => /line 2: invalid listen port/,
        "[Interface]\nPrivateKey"                         => /line 2: expected key = value/,
        "[Tunnel]"                                        => /line 1: unknown section \[Tunnel\]/,
        "[Peer]\nEndpoint = 198.51.100.7:1"               => /\[Peer\] without PublicKey/,
        "[Peer]\nPublicKey = x"                           => /invalid WireGuard key/,
        "[Peer]\nPublicKey = #{key(BOB_PUBLIC)}\nFoo = 1" => /unknown peer key foo/,
      }.each do |text, message|
        expect_raises(FreeBSD::Net::InvalidError, message) { WG::Settings.parse(text) }
      end
    end
  end

  it "records WireGuard directives in interface specs" do
    FreeBSD::Net::Spec.new.wireguard_settings.should be_nil
    spec = record_spec do
      private_key WG::Key.generate
      listen_port 51820
      peer key(BOB_PUBLIC), endpoint: "198.51.100.7:51820", allowed_ips: ["10.0.0.2/32"], keepalive: 25
      remove_peer key(ALICE_PUBLIC)
      replace_peers
      address "10.0.0.1/24"
    end
    settings = spec.wireguard_settings.not_nil!
    settings.listen_port.should eq(51820)
    settings.peers.size.should eq(2)
    settings.replace_peers?.should be_true
    spec.add_addresses.map(&.to_s).should eq(["10.0.0.1/24"])

    path = File.tempname("crwg", ".conf")
    File.write(path, "[Interface]\nPrivateKey = #{key(ALICE_PRIVATE)}\nAddress = 10.0.0.1/24\nMTU = 1380\n", perm: 0o600)
    begin
      quick = FreeBSD::Net::Spec.new
      quick.wireguard_config(path)
      quick.mtu_value.should eq(1380)
      quick.add_addresses.map(&.to_s).should eq(["10.0.0.1/24"])
      quick.wireguard_settings.try(&.private_key).should eq(key(ALICE_PRIVATE))
    ensure
      File.delete(path)
    end
  end

  it "tells WireGuard interfaces from others" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    lo = FreeBSD::Net.interface("lo0")
    lo.wireguard?.should be_false
    expect_raises(FreeBSD::Net::InvalidError, /lo0 is not a WireGuard interface/) { lo.wireguard }
    expect_raises(FreeBSD::Net::InvalidError, /lo0 is not a WireGuard interface/) { lo.configure_wireguard { listen_port 1 } }
  end
end

private def record_spec(&) : FreeBSD::Net::Spec
  spec = FreeBSD::Net::Spec.new
  with spec yield spec
  spec
end
