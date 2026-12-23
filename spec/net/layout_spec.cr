require "./spec_helper"

# Checks the mirrored structs and ioctl numbers against the system headers.
describe "FreeBSD::Net kernel interface layout" do
  it "matches <net/if.h> and <net/if_bridgevar.h>" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    cc = ["/usr/bin/cc", "/usr/bin/clang"].find { |path| File::Info.executable?(path) }
    pending!("no C compiler") unless cc
    dir = File.tempname("crnet_layout")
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
        #include <net/ethernet.h>
        #include <net/if_bridgevar.h>
        #include <net/if_vlan_var.h>
        #include <dev/wg/if_wg.h>
        #include <net/if_vxlan.h>
        #include <stdio.h>
        #include <stddef.h>
        #define S(n, t) printf("%s %zu\n", n, sizeof(struct t))
        #define O(n, t, f) printf("%s %zu\n", n, offsetof(struct t, f))
        #define I(x) printf("%s %lu\n", #x, (unsigned long)(x))
        int main(void) {
          S("Ifreq", ifreq); S("Ifdrv", ifdrv); S("Ifbreq", ifbreq); S("Ifbifconf", ifbifconf); S("Ifbareq", ifbareq); O("Ifbareq.flags", ifbareq, ifba_flags); O("Ifbareq.dst", ifbareq, ifba_dst); O("Ifbareq.vlan", ifbareq, ifba_vlan); S("Ifbaconf", ifbaconf);
          O("Ifreq.data", ifreq, ifr_ifru); O("Ifdrv.data", ifdrv, ifd_data); O("Ifbreq.pvid", ifbreq, ifbr_pvid);
          O("Ifbifconf.buf", ifbifconf, ifbic_ifbicu);
          I(SIOCSIFNAME); I(SIOCSIFVNET); I(SIOCSIFRVNET); I(SIOCSDRVSPEC); I(SIOCGDRVSPEC); I(SIOCGETVLAN); S("Ifbropreq", ifbropreq); S("Ifbrparam", ifbrparam);
          O("Ifbropreq.bridgeid", ifbropreq, ifbop_bridgeid); O("Ifbropreq.cost", ifbropreq, ifbop_root_path_cost);
          I(BRDGGIFFLGS); I(BRDGSIFFLGS); I(BRDGSCACHE); I(BRDGGCACHE); I(BRDGSTO); I(BRDGGTO); I(BRDGSPRI);
          I(BRDGSHT); I(BRDGSFD); I(BRDGSMA); I(BRDGSIFPRIO); I(BRDGSIFCOST); I(BRDGPARAM); I(BRDGSPROTO);
          I(BRDGSTXHC); I(BRDGSIFAMAX); S("Vlanreq", vlanreq);
          I(BRDGADD); I(BRDGDEL); I(BRDGGIFS); I(BRDGRTS); I(BRDGSADDR); I(BRDGDADDR); I(BRDGFLUSH);
          S("IfbifVlanReq", ifbif_vlan_req); O("IfbifVlanReq.set", ifbif_vlan_req, bv_set);
          I(BRDGSIFPVID); I(BRDGSIFVLANSET); I(BRDGGIFVLANSET); I(BRDGGFLAGS); I(BRDGSFLAGS); I(BRDGGDEFPVID);
          I(BRDGSDEFPVID); I(BRDGSIFVLANPROTO); I(IFBRF_VLANFILTER); I(IFBRF_DEFQINQ); I(IFBIF_QINQ);
          S("WgDataIo", wg_data_io); O("WgDataIo.size", wg_data_io, wgd_size); I(SIOCSWG); I(SIOCGWG);
          O("Ifreq.flagshigh", ifreq, ifr_ifru.ifru_flags[1]); I(SIOCSIFFLAGS); I(SIOCGIFFLAGS);
          S("Ifgroupreq", ifgroupreq); O("Ifgroupreq.len", ifgroupreq, ifgr_len); O("Ifgroupreq.group", ifgroupreq, ifgr_ifgru);
          I(SIOCAIFGROUP); I(SIOCGIFGROUP); I(SIOCDIFGROUP); I(SIOCGIFGMEMB);
          S("VxlanCmd", ifvxlancmd); O("VxlanCmd.port", ifvxlancmd, vxlcmd_port); O("VxlanCmd.mac", ifvxlancmd, vxlcmd_mac);
          O("VxlanCmd.ttl", ifvxlancmd, vxlcmd_ttl); O("VxlanCmd.sa", ifvxlancmd, vxlcmd_sa); O("VxlanCmd.ifname", ifvxlancmd, vxlcmd_ifname);
          S("VxlanCfg", ifvxlancfg); O("VxlanCfg.remote", ifvxlancfg, vxlc_remote_sa); O("VxlanCfg.mc", ifvxlancfg, vxlc_mc_ifindex);
          O("VxlanCfg.port_min", ifvxlancfg, vxlc_port_min); O("VxlanCfg.learn", ifvxlancfg, vxlc_learn); O("VxlanCfg.ttl", ifvxlancfg, vxlc_ttl);
          I(VXLAN_CMD_GET_CONFIG); I(VXLAN_CMD_SET_VNI); I(VXLAN_CMD_SET_LOCAL_ADDR); I(VXLAN_CMD_SET_REMOTE_ADDR);
          I(VXLAN_CMD_SET_LOCAL_PORT); I(VXLAN_CMD_SET_REMOTE_PORT); I(VXLAN_CMD_SET_PORT_RANGE);
          I(VXLAN_CMD_SET_FTABLE_TIMEOUT); I(VXLAN_CMD_SET_FTABLE_MAX); I(VXLAN_CMD_SET_MULTICAST_IF);
          I(VXLAN_CMD_SET_TTL); I(VXLAN_CMD_SET_LEARN); I(VXLAN_CMD_FTABLE_ENTRY_ADD);
          I(VXLAN_CMD_FTABLE_ENTRY_REM); I(VXLAN_CMD_FLUSH);
          I(VXLAN_VNI_MAX); I(VXLAN_PORT); I(VXLAN_LEGACY_PORT);
          return 0;
        }
        C
      Process.run(cc, [source, "-o", binary], error: STDERR).success?.should be_true
      lines = `#{binary}`.lines.to_h { |line| key, value = line.split(' ', 2); {key, value.to_u64} }
      lines["Ifreq"].should eq(sizeof(LibNet::Ifreq))
      lines["Ifreq"].should eq(sizeof(LibNet::IfreqJid))
      lines["Ifdrv"].should eq(sizeof(LibNet::Ifdrv))
      lines["Ifbreq"].should eq(sizeof(LibNet::Ifbreq))
      lines["Ifbareq"].should eq(sizeof(LibNet::Ifbareq))
      lines["Ifbaconf"].should eq(sizeof(LibNet::Ifbaconf))
      lines["Ifbareq.flags"].should eq(offsetof(LibNet::Ifbareq, @flags))
      lines["Ifbareq.dst"].should eq(offsetof(LibNet::Ifbareq, @dst))
      lines["Ifbareq.vlan"].should eq(offsetof(LibNet::Ifbareq, @vlan))
      lines["Ifbifconf"].should eq(sizeof(LibNet::Ifbifconf))
      lines["Ifreq.data"].should eq(offsetof(LibNet::Ifreq, @data))
      lines["Ifreq.data"].should eq(offsetof(LibNet::IfreqJid, @jid))
      lines["Ifdrv.data"].should eq(offsetof(LibNet::Ifdrv, @data))
      lines["Ifbreq.pvid"].should eq(offsetof(LibNet::Ifbreq, @pvid))
      lines["Ifbifconf.buf"].should eq(offsetof(LibNet::Ifbifconf, @buf))
      lines["SIOCSIFNAME"].should eq(FreeBSD::Net::IOC::SIOCSIFNAME)
      lines["SIOCSIFVNET"].should eq(FreeBSD::Net::IOC::SIOCSIFVNET)
      lines["SIOCSIFRVNET"].should eq(FreeBSD::Net::IOC::SIOCSIFRVNET)
      lines["SIOCSDRVSPEC"].should eq(FreeBSD::Net::IOC::SIOCSDRVSPEC)
      lines["SIOCGDRVSPEC"].should eq(FreeBSD::Net::IOC::SIOCGDRVSPEC)
      lines["SIOCGETVLAN"].should eq(FreeBSD::Net::IOC::SIOCGETVLAN)
      lines["WgDataIo"].should eq(sizeof(LibNet::WgDataIo))
      lines["WgDataIo.size"].should eq(offsetof(LibNet::WgDataIo, @size))
      lines["SIOCSWG"].should eq(FreeBSD::Net::IOC::SIOCSWG)
      lines["Ifreq.flagshigh"].should eq(offsetof(LibNet::IfreqFlags, @flagshigh))
      lines["Ifreq"].should eq(sizeof(LibNet::IfreqFlags))
      lines["SIOCSIFFLAGS"].should eq(FreeBSD::Net::IOC::SIOCSIFFLAGS)
      lines["SIOCGIFFLAGS"].should eq(FreeBSD::Net::IOC::SIOCGIFFLAGS)
      lines["SIOCGWG"].should eq(FreeBSD::Net::IOC::SIOCGWG)
      lines["Vlanreq"].should eq(sizeof(LibNet::Vlanreq))
      lines["IfbifVlanReq"].should eq(sizeof(LibNet::IfbifVlanReq))
      lines["IfbifVlanReq.set"].should eq(offsetof(LibNet::IfbifVlanReq, @set))
      lines["IFBRF_VLANFILTER"].should eq(FreeBSD::Net::BridgeVlan::VLANFILTER)
      lines["IFBRF_DEFQINQ"].should eq(FreeBSD::Net::BridgeVlan::DEFQINQ)
      lines["IFBIF_QINQ"].should eq(FreeBSD::Net::MemberFlags::Qinq.value)
      lines["BRDGADD"].should eq(FreeBSD::Net::IOC::BRDGADD)
      lines["BRDGDEL"].should eq(FreeBSD::Net::IOC::BRDGDEL)
      lines["BRDGGIFS"].should eq(FreeBSD::Net::IOC::BRDGGIFS)
      lines["BRDGRTS"].should eq(FreeBSD::Net::IOC::BRDGRTS)
      lines["BRDGSADDR"].should eq(FreeBSD::Net::IOC::BRDGSADDR)
      lines["BRDGDADDR"].should eq(FreeBSD::Net::IOC::BRDGDADDR)
      lines["BRDGFLUSH"].should eq(FreeBSD::Net::IOC::BRDGFLUSH)
      lines["Ifbropreq"].should eq(sizeof(LibNet::Ifbropreq))
      lines["Ifbrparam"].should eq(sizeof(LibNet::Ifbrparam))
      lines["Ifbropreq.bridgeid"].should eq(offsetof(LibNet::Ifbropreq, @bridgeid))
      lines["Ifbropreq.cost"].should eq(offsetof(LibNet::Ifbropreq, @root_path_cost))
      {% for name in %w[BRDGGIFFLGS BRDGSIFFLGS BRDGSCACHE BRDGGCACHE BRDGSTO BRDGGTO BRDGSPRI BRDGSHT BRDGSFD
                       BRDGSMA BRDGSIFPRIO BRDGSIFCOST BRDGPARAM BRDGSPROTO BRDGSTXHC BRDGSIFAMAX
                       BRDGSIFPVID BRDGSIFVLANSET BRDGGIFVLANSET BRDGGFLAGS BRDGSFLAGS BRDGGDEFPVID
                       BRDGSDEFPVID BRDGSIFVLANPROTO] %}
        {"{{ name.id }}", lines[{{ name }}]}.should eq({"{{ name.id }}", FreeBSD::Net::IOC::{{ name.id }}.to_u64})
      {% end %}
      lines["Ifgroupreq"].should eq(sizeof(LibNet::Ifgroupreq))
      lines["Ifgroupreq.len"].should eq(offsetof(LibNet::Ifgroupreq, @len))
      lines["Ifgroupreq.group"].should eq(offsetof(LibNet::Ifgroupreq, @group))
      {% for name in %w[SIOCAIFGROUP SIOCGIFGROUP SIOCDIFGROUP SIOCGIFGMEMB] %}
        {"{{ name.id }}", lines[{{ name }}]}.should eq({"{{ name.id }}", FreeBSD::Net::IOC::{{ name.id }}.to_u64})
      {% end %}
      lines["VxlanCmd"].should eq(sizeof(LibNet::VxlanCmd))
      lines["VxlanCmd.port"].should eq(offsetof(LibNet::VxlanCmd, @port))
      lines["VxlanCmd.mac"].should eq(offsetof(LibNet::VxlanCmd, @mac))
      lines["VxlanCmd.ttl"].should eq(offsetof(LibNet::VxlanCmd, @ttl))
      lines["VxlanCmd.sa"].should eq(offsetof(LibNet::VxlanCmd, @sa))
      lines["VxlanCmd.ifname"].should eq(offsetof(LibNet::VxlanCmd, @ifname))
      lines["VxlanCfg"].should eq(sizeof(LibNet::VxlanCfg))
      lines["VxlanCfg.remote"].should eq(offsetof(LibNet::VxlanCfg, @remote_sa))
      lines["VxlanCfg.mc"].should eq(offsetof(LibNet::VxlanCfg, @mc_ifindex))
      lines["VxlanCfg.port_min"].should eq(offsetof(LibNet::VxlanCfg, @port_min))
      lines["VxlanCfg.learn"].should eq(offsetof(LibNet::VxlanCfg, @learn))
      lines["VxlanCfg.ttl"].should eq(offsetof(LibNet::VxlanCfg, @ttl))
      {% for name in %w[VXLAN_CMD_GET_CONFIG VXLAN_CMD_SET_VNI VXLAN_CMD_SET_LOCAL_ADDR VXLAN_CMD_SET_REMOTE_ADDR
                       VXLAN_CMD_SET_LOCAL_PORT VXLAN_CMD_SET_REMOTE_PORT VXLAN_CMD_SET_PORT_RANGE
                       VXLAN_CMD_SET_FTABLE_TIMEOUT VXLAN_CMD_SET_FTABLE_MAX VXLAN_CMD_SET_MULTICAST_IF
                       VXLAN_CMD_SET_TTL VXLAN_CMD_SET_LEARN VXLAN_CMD_FTABLE_ENTRY_ADD
                       VXLAN_CMD_FTABLE_ENTRY_REM VXLAN_CMD_FLUSH] %}
        {"{{ name.id }}", lines[{{ name }}]}.should eq({"{{ name.id }}", FreeBSD::Net::IOC::{{ name.id }}.to_u64})
      {% end %}
      lines["VXLAN_VNI_MAX"].should eq(FreeBSD::Net::Vxlan::VNI_MAX)
      lines["VXLAN_PORT"].should eq(FreeBSD::Net::Vxlan::PORT)
      lines["VXLAN_LEGACY_PORT"].should eq(FreeBSD::Net::Vxlan::LEGACY_PORT)
    ensure
      FileUtils.rm_rf(dir) if dir
    end
  end
end
