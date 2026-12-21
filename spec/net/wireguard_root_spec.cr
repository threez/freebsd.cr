require "./spec_helper"
require "../../src/freebsd/jail/all"

private alias WG = FreeBSD::Net::WireGuard

private def wgcmd(*args : String) : String
  netcmd("/usr/bin/wg", *args)
end

# Root-only (CI): wg interfaces of our own, with peers on 127.0.0.1.
describe "FreeBSD::Net::WireGuard (root)" do
  it "creates, reads and changes a WireGuard interface" do
    pending!("requires root") unless NET_ROOT
    with_cleanup do |created|
      key = WG::Key.generate
      peer_key = WG::Key.generate.public_key
      psk = WG::Key.generate_preshared
      wg = FreeBSD::Net.create(:wg) do
        private_key key
        listen_port 51900
        fwmark 0x2a
        peer peer_key, endpoint: "127.0.0.1:51901", allowed_ips: ["10.99.1.2/32", "fd99:1::/64"],
          keepalive: 25, preshared_key: psk
        address "10.99.1.1/24"
        up
      end
      created << wg
      wg.wireguard?.should be_true
      # `up` reached the driver (SIOCSIFFLAGS), which opened the socket.
      netcmd("/usr/bin/sockstat", "-l", "-4", "-P", "udp", "-p", "51900").should contain(":51900")
      wg.kind.should eq("wg")

      config = wg.wireguard
      config.private_key.should eq(key)
      config.public_key.should eq(key.public_key)
      config.listen_port.should eq(51900)
      config.fwmark.should eq(0x2a)
      config.peers.size.should eq(1)
      peer = config.peers.first
      peer.public_key.should eq(peer_key)
      peer.preshared_key.should eq(psk)
      peer.endpoint.should eq(Socket::IPAddress.new("127.0.0.1", 51901))
      peer.allowed_ips.map(&.to_s).sort!.should eq(["10.99.1.2/32", "fd99:1::/64"])
      peer.persistent_keepalive.should eq(25)

      # wg(8) sees the same.
      wgcmd("show", wg.name, "public-key").strip.should eq(key.public_key.to_s)
      wgcmd("show", wg.name, "listen-port").strip.should eq("51900")
      wgcmd("show", wg.name, "endpoints").should contain("127.0.0.1:51901")
      showconf = wgcmd("showconf", wg.name)
      showconf.should contain("PrivateKey = #{key}")
      showconf.should contain("PresharedKey = #{psk}")

      # Changes: append an allowed IP, add and remove peers.
      second = WG::Key.generate.public_key
      wg.configure_wireguard do
        peer peer_key, allowed_ips: ["10.99.1.3/32"], replace_allowed_ips: false
        peer second, allowed_ips: ["10.99.2.0/24"]
      end
      wg.wireguard.peer?(peer_key).try(&.allowed_ips.size).should eq(3)
      wg.wireguard.peers.size.should eq(2)
      wg.configure_wireguard { remove_peer peer_key }
      wg.wireguard.peers.map(&.public_key).should eq([second])
      wg.update { replace_peers }
      wg.wireguard.peers.should be_empty

      # A wg-quick file: keys and peers replace, Address and MTU apply.
      path = File.tempname("crwg", ".conf")
      other = WG::Key.generate
      File.write(path, <<-CONF, perm: 0o600)
        [Interface]
        PrivateKey = #{other}
        ListenPort = 51902
        Address = 10.99.3.1/24
        MTU = 1380

        [Peer]
        PublicKey = #{peer_key}
        AllowedIPs = 10.99.3.2/32
        CONF
      begin
        wg = wg.load_wireguard_config(path)
      ensure
        File.delete(path)
      end
      loaded = wg.wireguard
      loaded.public_key.should eq(other.public_key)
      loaded.listen_port.should eq(51902)
      loaded.peers.map(&.public_key).should eq([peer_key])
      wg.mtu.should eq(1380)
      wg.addresses.map(&.to_s).should contain("10.99.3.1/24")

      # The read-back configuration feeds `wg setconf` unchanged.
      conf = File.tempname("crwg", ".conf")
      File.write(conf, loaded.to_conf)
      begin
        wgcmd("setconf", wg.name, conf)
      ensure
        File.delete(conf)
      end
      wg.wireguard.should eq(loaded)

      expect_raises(FreeBSD::Net::InvalidError) { FreeBSD::Net.interface("lo0").configure_wireguard { listen_port 1 } }
    end
  end

  it "builds a tunnel into a vnet jail" do
    pending!("requires root") unless NET_ROOT
    with_cleanup do |created|
      host_key = WG::Key.generate
      jail_key = WG::Key.generate
      # The jail's tunnel is created on the host: its UDP socket stays in
      # the host's network stack, its interface moves into the jail.
      jail_side = FreeBSD::Net.create(:wg)
      created << jail_side
      host = FreeBSD::Net.create(:wg) do
        private_key host_key
        listen_port 51910
        peer jail_key.public_key, endpoint: "127.0.0.1:51911", allowed_ips: ["10.99.9.2/32"]
        address "10.99.9.1/24"
        up
      end
      created << host
      spec = FreeBSD::Jail.spec("crwg#{Process.pid}") do
        path "/"
        allow :raw_sockets
        loopback
        vnet_interface jail_side do
          private_key jail_key
          listen_port 51911
          peer host_key.public_key, endpoint: "127.0.0.1:51910", allowed_ips: ["10.99.9.0/24"]
          address "10.99.9.2/24"
          up
        end
      end
      spec.with do |jail|
        FreeBSD::Net.exists?(jail_side.name).should be_false
        jail.in_vnet do
          FreeBSD::Net.interface(jail_side.name).wireguard.listen_port.should eq(51911)
        end
        jail.run("/sbin/ping", ["-c", "3", "-o", "-t", "10", "10.99.9.1"]).success?.should be_true
        peer = host.wireguard.peers.first
        peer.connected?.should be_true
        peer.rx_bytes.should be > 0
        peer.endpoint.should eq(Socket::IPAddress.new("127.0.0.1", 51911))
      end
      # The interface comes back to the host when the jail goes away.
      10.times do
        break if FreeBSD::Net.exists?(jail_side.name)
        sleep 0.2.seconds
      end
    end
  end
end
