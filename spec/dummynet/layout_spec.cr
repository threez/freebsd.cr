require "./spec_helper"
require "file_utils"

# Checks the mirrored dummynet structs and constants against the system
# headers.
describe "FreeBSD::Dummynet kernel interface layout" do
  it "matches <netinet/ip_dummynet.h>" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% else %}
      cc = ["/usr/bin/cc", "/usr/bin/clang"].find { |path| File::Info.executable?(path) }
      pending!("no C compiler") unless cc
      dir = File.tempname("crdn_layout")
      Dir.mkdir_p(dir)
      begin
        source = File.join(dir, "probe.c")
        binary = File.join(dir, "probe")
        File.write(source, <<-'C')
          #include <sys/types.h>
          #include <sys/socket.h>
          #include <net/if.h>
          #include <netinet/in.h>
          #include <netinet/ip_fw.h>
          #include <netinet/ip_dummynet.h>
          #include <stdio.h>
          #include <stddef.h>
          #define S(n, t) printf("%s %zu\n", n, sizeof(struct t))
          #define O(n, t, f) printf("%s %zu\n", n, offsetof(struct t, f))
          #define I(x) printf("%s %ld\n", #x, (long)(x))
          int main(void) {
            S("ID", dn_id); O("ID.ID", dn_id, id);
            S("FID", ipfw_flow_id); O("FID.PROTO", ipfw_flow_id, proto); O("FID.ADDR_TYPE", ipfw_flow_id, addr_type);
            O("FID.SRC_IP6", ipfw_flow_id, src_ip6); O("FID.EXTRA", ipfw_flow_id, extra);
            S("LINK", dn_link); O("LINK.DELAY", dn_link, delay); O("LINK.BURST", dn_link, burst);
            S("FS", dn_fs); O("FS.FLOW_MASK", dn_fs, flow_mask); O("FS.SCHED_NR", dn_fs, sched_nr);
            O("FS.W_Q", dn_fs, w_q); O("FS.PLR", dn_fs, plr);
            S("FLOW", dn_flow); O("FLOW.TOT_PKTS", dn_flow, tot_pkts); O("FLOW.DROPS", dn_flow, drops);
            S("SCH", dn_sch); O("SCH.NAME", dn_sch, name); O("SCH.MASK", dn_sch, sched_mask);
            S("EP", dn_extra_parms); O("EP.NR", dn_extra_parms, nr); O("EP.PAR", dn_extra_parms, par);
            I(IP_DUMMYNET3); I(DN_API_VERSION); I(DN_MAX_ID); I(DN_LINK); I(DN_FS); I(DN_SCH); I(DN_FLOW);
            I(DN_TEXT); I(DN_CMD_CONFIG); I(DN_CMD_DELETE); I(DN_CMD_GET); I(DN_CMD_FLUSH);
            I(DN_AQM_PARAMS); I(DN_SCH_PARAMS); I(DN_HAVE_MASK); I(DN_NOERROR); I(DN_QSIZE_BYTES);
            I(DN_IS_RED); I(DN_IS_GENTLE_RED); I(DN_IS_ECN); I(DN_IS_AQM); I(DN_PIPE_CMD); I(SCALE_RED);
            I(DN_MAX_EXTRA_PARM);
            return 0;
          }
          C
        Process.run(cc, [source, "-o", binary], error: STDERR).success?.should be_true
        lines = `#{binary}`.lines.to_h { |line| key, value = line.split(' ', 2); {key, value.to_i64} }
        {
          "ID"                => sizeof(LibDummynet::DnId),
          "ID.ID"             => offsetof(LibDummynet::DnId, @id),
          "FID"               => sizeof(LibDummynet::IpfwFlowId),
          "FID.PROTO"         => offsetof(LibDummynet::IpfwFlowId, @proto),
          "FID.ADDR_TYPE"     => offsetof(LibDummynet::IpfwFlowId, @addr_type),
          "FID.SRC_IP6"       => offsetof(LibDummynet::IpfwFlowId, @src_ip6),
          "FID.EXTRA"         => offsetof(LibDummynet::IpfwFlowId, @extra),
          "LINK"              => sizeof(LibDummynet::DnLink),
          "LINK.DELAY"        => offsetof(LibDummynet::DnLink, @delay),
          "LINK.BURST"        => offsetof(LibDummynet::DnLink, @burst),
          "FS"                => sizeof(LibDummynet::DnFs),
          "FS.FLOW_MASK"      => offsetof(LibDummynet::DnFs, @flow_mask),
          "FS.SCHED_NR"       => offsetof(LibDummynet::DnFs, @sched_nr),
          "FS.W_Q"            => offsetof(LibDummynet::DnFs, @w_q),
          "FS.PLR"            => offsetof(LibDummynet::DnFs, @plr),
          "FLOW"              => sizeof(LibDummynet::DnFlow),
          "FLOW.TOT_PKTS"     => offsetof(LibDummynet::DnFlow, @tot_pkts),
          "FLOW.DROPS"        => offsetof(LibDummynet::DnFlow, @drops),
          "SCH"               => sizeof(LibDummynet::DnSch),
          "SCH.NAME"          => offsetof(LibDummynet::DnSch, @name),
          "SCH.MASK"          => offsetof(LibDummynet::DnSch, @sched_mask),
          "EP"                => sizeof(LibDummynet::DnExtraParms),
          "EP.NR"             => offsetof(LibDummynet::DnExtraParms, @nr),
          "EP.PAR"            => offsetof(LibDummynet::DnExtraParms, @par),
          "IP_DUMMYNET3"      => LibDummynet::IP_DUMMYNET3,
          "DN_API_VERSION"    => LibDummynet::DN_API_VERSION,
          "DN_MAX_ID"         => LibDummynet::DN_MAX_ID,
          "DN_LINK"           => LibDummynet::DN_LINK,
          "DN_FS"             => LibDummynet::DN_FS,
          "DN_SCH"            => LibDummynet::DN_SCH,
          "DN_FLOW"           => LibDummynet::DN_FLOW,
          "DN_TEXT"           => LibDummynet::DN_TEXT,
          "DN_CMD_CONFIG"     => LibDummynet::DN_CMD_CONFIG,
          "DN_CMD_DELETE"     => LibDummynet::DN_CMD_DELETE,
          "DN_CMD_GET"        => LibDummynet::DN_CMD_GET,
          "DN_CMD_FLUSH"      => LibDummynet::DN_CMD_FLUSH,
          "DN_AQM_PARAMS"     => LibDummynet::DN_AQM_PARAMS,
          "DN_SCH_PARAMS"     => LibDummynet::DN_SCH_PARAMS,
          "DN_HAVE_MASK"      => LibDummynet::DN_HAVE_MASK,
          "DN_NOERROR"        => LibDummynet::DN_NOERROR,
          "DN_QSIZE_BYTES"    => LibDummynet::DN_QSIZE_BYTES,
          "DN_IS_RED"         => LibDummynet::DN_IS_RED,
          "DN_IS_GENTLE_RED"  => LibDummynet::DN_IS_GENTLE_RED,
          "DN_IS_ECN"         => LibDummynet::DN_IS_ECN,
          "DN_IS_AQM"         => LibDummynet::DN_IS_AQM,
          "DN_PIPE_CMD"       => LibDummynet::DN_PIPE_CMD,
          "SCALE_RED"         => LibDummynet::SCALE_RED,
          "DN_MAX_EXTRA_PARM" => LibDummynet::DN_MAX_EXTRA_PARM,
        }.each do |key, value|
          {key, value.to_i64}.should eq({key, lines[key]})
        end
      ensure
        FileUtils.rm_rf(dir)
      end
    {% end %}
  end
end
