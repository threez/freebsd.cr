require "./spec_helper"

describe "FreeBSD::Netgraph kernel interface layout" do
  it "matches <netgraph/ng_message.h>" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    cc = ["/usr/bin/cc", "/usr/bin/clang"].find { |path| File::Info.executable?(path) }
    pending!("no C compiler") unless cc
    dir = File.tempname("crng_layout")
    Dir.mkdir_p(dir)
    begin
      source = File.join(dir, "probe.c")
      binary = File.join(dir, "probe")
      File.write(source, <<-'C')
        #include <sys/types.h>
        #include <netgraph.h>
        #include <stdio.h>
        #define S(n, t) printf("%s %zu\n", n, sizeof(struct t))
        #define I(x) printf("%s %lu\n", #x, (unsigned long)(x))
        int main(void) {
          S("NgMsghdr", ng_msghdr); S("Nodeinfo", nodeinfo); S("Linkinfo", linkinfo);
          S("NgmMkpeer", ngm_mkpeer); S("NgmConnect", ngm_connect); S("NgmName", ngm_name); S("NgmRmhook", ngm_rmhook);
          I(NGM_GENERIC_COOKIE); I(NGM_SHUTDOWN); I(NGM_MKPEER); I(NGM_CONNECT); I(NGM_NAME); I(NGM_RMHOOK);
          I(NGM_NODEINFO); I(NGM_LISTHOOKS); I(NGM_LISTNODES); I(NG_PATHSIZ); I(NG_NODESIZ);
          return 0;
        }
        C
      Process.run(cc, [source, "-o", binary], error: STDERR).success?.should be_true
      lines = `#{binary}`.lines.to_h { |line| key, value = line.split(' ', 2); {key, value.to_u64} }
      lines["NgMsghdr"].should eq(sizeof(LibNetgraph::NgMsghdr))
      lines["Nodeinfo"].should eq(sizeof(LibNetgraph::Nodeinfo))
      lines["Linkinfo"].should eq(sizeof(LibNetgraph::Linkinfo))
      lines["NgmMkpeer"].should eq(sizeof(LibNetgraph::NgmMkpeer))
      lines["NgmConnect"].should eq(sizeof(LibNetgraph::NgmConnect))
      lines["NgmName"].should eq(sizeof(LibNetgraph::NgmName))
      lines["NgmRmhook"].should eq(sizeof(LibNetgraph::NgmRmhook))
      {% for name in %w[NGM_GENERIC_COOKIE NGM_SHUTDOWN NGM_MKPEER NGM_CONNECT NGM_NAME NGM_RMHOOK NGM_NODEINFO
                       NGM_LISTHOOKS NGM_LISTNODES NG_PATHSIZ NG_NODESIZ] %}
        {"{{ name.id }}", lines[{{ name }}]}.should eq({"{{ name.id }}", LibNetgraph::{{ name.id }}.to_u64})
      {% end %}
    ensure
      FileUtils.rm_rf(dir) if dir
    end
  end
end

describe FreeBSD::Netgraph do
  it "unquotes text replies and refuses bad names" do
    FreeBSD::Netgraph.unquote(%("ngeth0")).should eq("ngeth0")
    FreeBSD::Netgraph.unquote(%("a\\"b")).should eq(%(a"b))
    FreeBSD::Netgraph.unquote("{ x=1 }").should eq("{ x=1 }")
    {% if flag?(:freebsd) %}
      expect_raises(FreeBSD::Netgraph::InvalidError) { FreeBSD::Netgraph.fixed("a:b", 32, "node name") }
      expect_raises(FreeBSD::Netgraph::InvalidError) { FreeBSD::Netgraph.fixed("x" * 32, 32, "hook name") }
      expect_raises(FreeBSD::Netgraph::InvalidError) { FreeBSD::Netgraph.fixed("", 32, "node type") }
      FreeBSD::Netgraph.fixed("link0", 32, "hook name")[0, 5].should eq("link0".to_slice)
    {% end %}
    FreeBSD::Netgraph::NodeInfo.new(nil, "eiface", 0x1a_u32, 1_u32).path.should eq("[1a]:")
    FreeBSD::Netgraph::NodeInfo.new("sw", "bridge", 1_u32, 0_u32).path.should eq("sw:")
  end
end
