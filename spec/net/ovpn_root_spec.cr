require "./spec_helper"

private alias Ovpn = FreeBSD::Net::Ovpn

# Root-only (CI): an ovpn interface of our own with a peer on the loopback
# address, so nothing leaves the host. Keys use the cipher "none" (no
# crypto driver needed); AES-GCM is tried and skipped where the kernel has
# no driver for it.
describe "FreeBSD::Net::Ovpn (root)" do
  it "creates an interface and manages a peer" do
    pending!("requires root") unless NET_ROOT
    pending!("no if_ovpn") unless FreeBSD::Kld.loaded?("if_ovpn") || File.exists?("/boot/kernel/if_ovpn.ko")
    socket = UDPSocket.new
    begin
      socket.bind("127.0.0.1", 0)
      with_cleanup do |created|
        iface = FreeBSD::Net.create(:ovpn) { address "10.99.2.1/24" }
        created << iface
        iface.ovpn?.should be_true
        dco = iface.ovpn
        dco.peers.should be_empty
        dco.pending.should eq(0)
        dco.next_notification.should be_nil

        # The mode can only change while the interface is down.
        dco.ifmode(:broadcast)
        netcmd("ifconfig", iface.name).lines.first.should contain("BROADCAST")
        dco.ifmode(:point_to_point)
        netcmd("ifconfig", iface.name).lines.first.should contain("POINTOPOINT")

        dco.new_peer(1, socket, remote: "127.0.0.1:9", vpn_ipv4: "10.99.2.2")
        dco.peers.should eq([1])
        expect_raises(FreeBSD::Net::ExistsError) { dco.new_peer(1, socket, remote: "127.0.0.1:9") }
        expect_raises(FreeBSD::Net::NotFoundError) { dco.del_peer(99) }

        none = Ovpn::KeyDirection.none
        dco.new_key(1, key_id: 0, cipher: Ovpn::Cipher::None, encrypt: none, decrypt: none, allow_none: true)
        # No secondary key to swap to yet.
        expect_raises(FreeBSD::Net::Error) { dco.swap_keys(1) }
        dco.new_key(1, key_id: 1, cipher: "none", encrypt: none, decrypt: none, slot: Ovpn::KeySlot::Secondary, allow_none: true)
        dco.swap_keys(1)
        dco.del_key(1, Ovpn::KeySlot::Secondary)
        expect_raises(FreeBSD::Net::NotFoundError) { dco.new_key(42, key_id: 0, cipher: :none, encrypt: none, decrypt: none, allow_none: true) }

        begin
          key = Ovpn::KeyDirection.new(Random::Secure.random_bytes(32), Random::Secure.random_bytes(8))
          dco.new_key(1, key_id: 2, cipher: :aes_256_gcm, encrypt: key, decrypt: key, slot: Ovpn::KeySlot::Secondary)
          dco.del_key(1, Ovpn::KeySlot::Secondary)
        rescue FreeBSD::Net::Error
          # No crypto driver for AES-GCM in this kernel.
        ensure
          key.try(&.wipe)
        end

        dco.keepalive(1, interval: 10, timeout: 600)
        dco.start
        shown = netcmd("ifconfig", iface.name)
        shown.lines.first.should contain("UP")
        # Only an interface that is down may change its mode.
        expect_raises(FreeBSD::Net::BusyError) { dco.ifmode(:broadcast) }

        stats = dco.stats
        stats.data.input.should eq(0)
        stats.control.output.should eq(0)
        peer_stats = dco.peer_stats
        peer_stats.map(&.peer_id).should eq([1])
        peer_stats.first.packets.should eq(Ovpn::Counters.new(0, 0))

        dco.del_peer(1)
        dco.peers.should be_empty
        events = [] of Ovpn::Notification
        dco.each_notification { |event| events << event }
        events.each(&.peer_id.should(eq(1)))
        events.first?.try(&.type).should eq(Ovpn::NotificationType::DelPeer) unless events.empty?
      end
    ensure
      socket.try(&.close)
    end
  end
end
