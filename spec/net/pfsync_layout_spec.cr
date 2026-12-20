require "./spec_helper"

# Checks the pfsync and ovpn structs and ioctl numbers against the system
# headers.
describe "FreeBSD::Net pfsync kernel interface layout" do
  it "matches <net/if_pfsync.h>" do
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
    ensure
      FileUtils.rm_rf(dir) if dir
    end
  end
end
