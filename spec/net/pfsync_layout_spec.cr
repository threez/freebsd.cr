require "./spec_helper"

# Checks the pfsync and ovpn structs and ioctl numbers against the system
# headers.
describe "FreeBSD::Net pfsync / ovpn kernel interface layout" do
  it "matches <net/if_pfsync.h> and <net/if_ovpn.h>" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    cc = ["/usr/bin/cc", "/usr/bin/clang"].find { |path| File::Info.executable?(path) }
    pending!("no C compiler") unless cc
    dir = File.tempname("crnet_pfsync")
    Dir.mkdir_p(dir)
    begin
      source = File.join(dir, "probe.c")
      binary = File.join(dir, "probe")
      File.write(source, <<-'C')
        #include <sys/types.h>
        #include <sys/ioctl.h>
        #include <sys/socket.h>
        #include <sys/sockio.h>
        #include <net/if.h>
        #include <net/if_pfsync.h>
        #include <net/if_ovpn.h>
        #include <stdio.h>
        #include <stddef.h>
        #define S(n, t) printf("%s %zu\n", n, sizeof(struct t))
        #define O(n, t, f) printf("%s %zu\n", n, offsetof(struct t, f))
        #define I(x) printf("%s %lu\n", #x, (unsigned long)(x))
        int main(void) {
          S("Ifreq", ifreq); O("IfreqNv.buf_length", ifreq, ifr_ifru.ifru_nv.buf_length);
          O("IfreqNv.length", ifreq, ifr_ifru.ifru_nv.length); O("IfreqNv.buffer", ifreq, ifr_ifru.ifru_nv.buffer);
          S("Pfsyncstats", pfsyncstats);
          O("Pfsyncstats.iacts", pfsyncstats, pfsyncs_iacts); O("Pfsyncstats.oacts", pfsyncstats, pfsyncs_oacts);
          O("Pfsyncstats.oerrors", pfsyncstats, pfsyncs_oerrors); O("Pfsyncstats.badauth", pfsyncstats, pfsyncs_badauth);
          I(SIOCSETPFSYNC); I(SIOCGETPFSYNC); I(SIOCSETPFSYNCNV); I(SIOCGETPFSYNCNV);
          I(PFSYNC_ACT_MAX); I(PFSYNCF_OK); I(PFSYNCF_DEFER); I(PFSYNC_ACT_UPD_1500);
          I(OVPN_NEW_PEER); I(OVPN_DEL_PEER); I(OVPN_GET_STATS); I(OVPN_NEW_KEY); I(OVPN_SWAP_KEYS);
          I(OVPN_DEL_KEY); I(OVPN_SET_PEER); I(OVPN_START_VPN); I(OVPN_POLL_PKT); I(OVPN_GET_PKT);
          I(OVPN_SET_IFMODE); I(OVPN_GET_PEER_STATS); I(OVPN_MAX_REQUEST_SIZE);
          I(OVPN_NOTIF_DEL_PEER); I(OVPN_NOTIF_ROTATE_KEY); I(OVPN_NOTIF_FLOAT);
          I(OVPN_DEL_REASON_REQUESTED); I(OVPN_DEL_REASON_TIMEOUT);
          I(OVPN_KEY_SLOT_PRIMARY); I(OVPN_KEY_SLOT_SECONDARY);
          I(IFF_POINTOPOINT); I(IFF_BROADCAST); I(IFF_MULTICAST);
          return 0;
        }
        C
      Process.run(cc, [source, "-o", binary], error: STDERR).success?.should be_true
      lines = `#{binary}`.lines.to_h { |line| key, value = line.split(' ', 2); {key, value.to_u64} }
      lines["Ifreq"].should eq(sizeof(LibNet::IfreqNv))
      lines["IfreqNv.buf_length"].should eq(offsetof(LibNet::IfreqNv, @buf_length))
      lines["IfreqNv.length"].should eq(offsetof(LibNet::IfreqNv, @length))
      lines["IfreqNv.buffer"].should eq(offsetof(LibNet::IfreqNv, @buffer))
      lines["Pfsyncstats"].should eq(FreeBSD::Net::PfSync::Stats::SIZE)
      lines["Pfsyncstats.iacts"].should eq(16 * 8)
      lines["Pfsyncstats.oacts"].should eq((16 + 17) * 8)
      lines["Pfsyncstats.oerrors"].should eq(15 * 8)
      lines["Pfsyncstats.badauth"].should eq(8 * 8)
      lines["PFSYNC_ACT_MAX"].should eq(FreeBSD::Net::PfSync::ACTIONS.size)
      lines["PFSYNC_ACT_UPD_1500"].should eq(FreeBSD::Net::PfSync::ACTIONS.index("upd_1500"))
      lines["PFSYNCF_OK"].should eq(FreeBSD::Net::PfSync::FLAG_OK)
      lines["PFSYNCF_DEFER"].should eq(FreeBSD::Net::PfSync::FLAG_DEFER)
      lines["SIOCSETPFSYNC"].should eq(FreeBSD::Net::IOC::SIOCSETPFSYNC)
      lines["SIOCGETPFSYNC"].should eq(FreeBSD::Net::IOC::SIOCGETPFSYNC)
      lines["SIOCSETPFSYNCNV"].should eq(FreeBSD::Net::IOC::SIOCSETPFSYNCNV)
      lines["SIOCGETPFSYNCNV"].should eq(FreeBSD::Net::IOC::SIOCGETPFSYNCNV)

      lines["OVPN_NEW_PEER"].should eq(FreeBSD::Net::Ovpn::Command::NewPeer.value)
      lines["OVPN_DEL_PEER"].should eq(FreeBSD::Net::Ovpn::Command::DelPeer.value)
      lines["OVPN_GET_STATS"].should eq(FreeBSD::Net::Ovpn::Command::GetStats.value)
      lines["OVPN_NEW_KEY"].should eq(FreeBSD::Net::Ovpn::Command::NewKey.value)
      lines["OVPN_SWAP_KEYS"].should eq(FreeBSD::Net::Ovpn::Command::SwapKeys.value)
      lines["OVPN_DEL_KEY"].should eq(FreeBSD::Net::Ovpn::Command::DelKey.value)
      lines["OVPN_SET_PEER"].should eq(FreeBSD::Net::Ovpn::Command::SetPeer.value)
      lines["OVPN_START_VPN"].should eq(FreeBSD::Net::Ovpn::Command::StartVpn.value)
      lines["OVPN_POLL_PKT"].should eq(FreeBSD::Net::Ovpn::Command::PollPkt.value)
      lines["OVPN_GET_PKT"].should eq(FreeBSD::Net::Ovpn::Command::GetPkt.value)
      lines["OVPN_SET_IFMODE"].should eq(FreeBSD::Net::Ovpn::Command::SetIfmode.value)
      lines["OVPN_GET_PEER_STATS"].should eq(FreeBSD::Net::Ovpn::Command::GetPeerStats.value)
      lines["OVPN_MAX_REQUEST_SIZE"].should eq(FreeBSD::Net::Ovpn::MAX_REQUEST_SIZE)
      lines["OVPN_NOTIF_DEL_PEER"].should eq(FreeBSD::Net::Ovpn::NotificationType::DelPeer.value)
      lines["OVPN_NOTIF_ROTATE_KEY"].should eq(FreeBSD::Net::Ovpn::NotificationType::RotateKey.value)
      lines["OVPN_NOTIF_FLOAT"].should eq(FreeBSD::Net::Ovpn::NotificationType::Float.value)
      lines["OVPN_DEL_REASON_REQUESTED"].should eq(FreeBSD::Net::Ovpn::DelReason::Requested.value)
      lines["OVPN_DEL_REASON_TIMEOUT"].should eq(FreeBSD::Net::Ovpn::DelReason::Timeout.value)
      lines["OVPN_KEY_SLOT_PRIMARY"].should eq(FreeBSD::Net::Ovpn::KeySlot::Primary.value)
      lines["OVPN_KEY_SLOT_SECONDARY"].should eq(FreeBSD::Net::Ovpn::KeySlot::Secondary.value)
      lines["IFF_POINTOPOINT"].should eq(FreeBSD::Net::Ovpn::IFF_POINTOPOINT)
      lines["IFF_BROADCAST"].should eq(FreeBSD::Net::Ovpn::IFF_BROADCAST)
      lines["IFF_MULTICAST"].should eq(FreeBSD::Net::Ovpn::IFF_MULTICAST)
    ensure
      FileUtils.rm_rf(dir) if dir
    end
  end
end
