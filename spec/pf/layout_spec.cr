require "./spec_helper"
require "file_utils"

# Checks every mirrored struct size/offset and ioctl number against the
# system headers by compiling a small C program (needs cc, as on FreeBSD).
describe "FreeBSD::PF kernel interface layout" do
  it "matches <net/pfvar.h>" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    cc = ["/usr/bin/cc", "/usr/bin/clang"].find { |path| File::Info.executable?(path) }
    pending!("no C compiler") unless cc
    dir = File.tempname("crpf_layout")
    Dir.mkdir_p(dir)
    begin
      source = File.join(dir, "probe.c")
      binary = File.join(dir, "probe")
      File.write(source, <<-'C')
        #include <sys/types.h>
        #include <sys/ioctl.h>
        #include <sys/socket.h>
        #include <net/if.h>
        #include <netinet/in.h>
        #include <net/pfvar.h>
        #include <stdio.h>
        #include <stddef.h>
        #define S(n, t) printf("%s %zu\n", n, sizeof(struct t))
        #define O(n, t, f) printf("%s %zu\n", n, offsetof(struct t, f))
        #define I(x) printf("%s %lu\n", #x, (unsigned long)(x))
        int main(void) {
          S("PfRuleAddr", pf_rule_addr); S("PfiocSrcNodeKill", pfioc_src_node_kill);
          O("PfiocSrcNodeKill.killed", pfioc_src_node_kill, psnk_killed); I(DIOCKILLSRCNODES);
          S("PfiocNv", pfioc_nv); S("PfAddrWrap", pf_addr_wrap); S("PfPooladdr", pf_pooladdr);
          S("PfiocPooladdr", pfioc_pooladdr); S("PfiocRule", pfioc_rule); S("PfiocRuleset", pfioc_ruleset);
          S("PfiocTransE", pfioc_trans_e); S("PfiocTrans", pfioc_trans); S("PfrTable", pfr_table);
          S("PfrAddr", pfr_addr); S("PfrAstats", pfr_astats); S("PfrTstats", pfr_tstats);
          S("PfiocTable", pfioc_table); S("PfiocTm", pfioc_tm); S("PfiocLimit", pfioc_limit);
          S("PfiocIf", pfioc_if); S("PfiocIface", pfioc_iface); S("PfiKif", pfi_kif);
          O("PfiocRule.rule_action", pfioc_rule, rule.action); O("PfiocPooladdr.addr", pfioc_pooladdr, addr);
          O("PfiocPooladdr.af", pfioc_pooladdr, af); O("PfAddrWrap.type", pf_addr_wrap, type);
          O("PfPooladdr.ifname", pf_pooladdr, ifname); O("PfrTstats.match", pfr_tstats, pfrts_match);
          O("PfrTstats.refcnt", pfr_tstats, pfrts_refcnt); O("PfrAstats.tzero", pfr_astats, pfras_tzero);
          O("PfiocTable.ticket", pfioc_table, pfrio_ticket); O("PfiKif.flags", pfi_kif, pfik_flags);
          O("PfiKif.rulerefs", pfi_kif, pfik_rulerefs);
          I(DIOCSTART); I(DIOCSTOP); I(DIOCADDRULENV); I(DIOCGETRULES); I(DIOCGETRULENV);
          I(DIOCCLRSTATESNV); I(DIOCSETSTATUSIF); I(DIOCGETSTATUSNV); I(DIOCCLRSTATUS); I(DIOCSETDEBUG);
          I(DIOCSETTIMEOUT); I(DIOCGETTIMEOUT); I(DIOCCLRRULECTRS); I(DIOCGETLIMIT); I(DIOCSETLIMIT);
          I(DIOCKILLSTATESNV); I(DIOCBEGINADDRS); I(DIOCADDADDR); I(DIOCGETADDRS); I(DIOCGETADDR);
          I(DIOCGETRULESETS); I(DIOCGETRULESET); I(DIOCRCLRTABLES); I(DIOCRADDTABLES); I(DIOCRDELTABLES);
          I(DIOCRGETTABLES); I(DIOCRGETTSTATS); I(DIOCRCLRTSTATS); I(DIOCRCLRADDRS); I(DIOCRADDADDRS);
          I(DIOCRDELADDRS); I(DIOCRSETADDRS); I(DIOCRGETADDRS); I(DIOCRGETASTATS); I(DIOCRCLRASTATS);
          I(DIOCRTSTADDRS); I(DIOCRSETTFLAGS); I(DIOCRINADEFINE); I(DIOCXBEGIN); I(DIOCXCOMMIT);
          I(DIOCXROLLBACK); I(DIOCCLRSRCNODES); I(DIOCSETHOSTID); I(DIOCIGETIFACES); I(DIOCSETIFFLAG);
          I(DIOCCLRIFFLAG);
          I(PF_RULESET_TABLE); I(PFTM_MAX); I(PF_RULE_MAX_LABEL_COUNT); I(PFR_TFLAG_PERSIST);
          I(PFR_TFLAG_CONST); I(PFR_TFLAG_ACTIVE); I(PFR_TFLAG_REFERENCED); I(PFR_TFLAG_REFDANCHOR);
          I(PFR_TFLAG_COUNTERS); I(PFR_FLAG_ADDRSTOO); I(PFR_FLAG_ALLRSETS); I(PFI_IFLAG_SKIP);
          I(PFRULE_RETURNRST); I(PFRULE_RETURNICMP); I(PFRULE_RETURN); I(PFRULE_NOSYNC);
          I(PFRULE_SRCTRACK); I(PFRULE_RULESRCTRACK); I(PFRULE_IFBOUND); I(PFRULE_STATESLOPPY);
          I(PF_FLUSH); I(PF_FLUSH_GLOBAL); I(PFSTATE_SETPRIO); I(PF_PRIO_ZERO);
          I(PF_POOL_STICKYADDR); I(PF_MATCH); I(PF_RDR); I(PF_BINAT);
          return 0;
        }
        C
      status = Process.run(cc, [source, "-o", binary], error: STDERR)
      status.success?.should be_true
      lines = `#{binary}`.lines.to_h { |line| k, v = line.split(' ', 2); {k, v.to_u64} }

      lines["PfiocNv"].should eq(sizeof(LibPF::PfiocNv))
      lines["PfRuleAddr"].should eq(sizeof(LibPF::PfRuleAddr))
      lines["PfiocSrcNodeKill"].should eq(sizeof(LibPF::PfiocSrcNodeKill))
      lines["PfiocSrcNodeKill.killed"].should eq(offsetof(LibPF::PfiocSrcNodeKill, @killed))
      lines["DIOCKILLSRCNODES"].should eq(FreeBSD::PF::IOC::DIOCKILLSRCNODES)
      lines["PfAddrWrap"].should eq(sizeof(LibPF::PfAddrWrap))
      lines["PfPooladdr"].should eq(sizeof(LibPF::PfPooladdr))
      lines["PfiocPooladdr"].should eq(sizeof(LibPF::PfiocPooladdr))
      lines["PfiocRule"].should eq(sizeof(LibPF::PfiocRule))
      lines["PfiocRuleset"].should eq(sizeof(LibPF::PfiocRuleset))
      lines["PfiocTransE"].should eq(sizeof(LibPF::PfiocTransE))
      lines["PfiocTrans"].should eq(sizeof(LibPF::PfiocTrans))
      lines["PfrTable"].should eq(sizeof(LibPF::PfrTable))
      lines["PfrAddr"].should eq(sizeof(LibPF::PfrAddr))
      lines["PfrAstats"].should eq(sizeof(LibPF::PfrAstats))
      lines["PfrTstats"].should eq(sizeof(LibPF::PfrTstats))
      lines["PfiocTable"].should eq(sizeof(LibPF::PfiocTable))
      lines["PfiocTm"].should eq(sizeof(LibPF::PfiocTm))
      lines["PfiocLimit"].should eq(sizeof(LibPF::PfiocLimit))
      lines["PfiocIf"].should eq(sizeof(LibPF::PfiocIf))
      lines["PfiocIface"].should eq(sizeof(LibPF::PfiocIface))
      lines["PfiKif"].should eq(sizeof(LibPF::PfiKif))

      lines["PfiocRule.rule_action"].should eq(offsetof(LibPF::PfiocRule, @rule_action))
      lines["PfiocPooladdr.addr"].should eq(offsetof(LibPF::PfiocPooladdr, @addr))
      lines["PfiocPooladdr.af"].should eq(offsetof(LibPF::PfiocPooladdr, @af))
      lines["PfAddrWrap.type"].should eq(offsetof(LibPF::PfAddrWrap, @type))
      lines["PfPooladdr.ifname"].should eq(offsetof(LibPF::PfPooladdr, @ifname))
      lines["PfrTstats.match"].should eq(offsetof(LibPF::PfrTstats, @match))
      lines["PfrTstats.refcnt"].should eq(offsetof(LibPF::PfrTstats, @refcnt))
      lines["PfrAstats.tzero"].should eq(offsetof(LibPF::PfrAstats, @tzero))
      lines["PfiocTable.ticket"].should eq(offsetof(LibPF::PfiocTable, @ticket))
      lines["PfiKif.flags"].should eq(offsetof(LibPF::PfiKif, @flags))
      lines["PfiKif.rulerefs"].should eq(offsetof(LibPF::PfiKif, @rulerefs))

      {% for name in %w[DIOCSTART DIOCSTOP DIOCADDRULENV DIOCGETRULES DIOCGETRULENV DIOCCLRSTATESNV
                       DIOCSETSTATUSIF DIOCGETSTATUSNV DIOCCLRSTATUS DIOCSETDEBUG DIOCSETTIMEOUT
                       DIOCGETTIMEOUT DIOCCLRRULECTRS DIOCGETLIMIT DIOCSETLIMIT DIOCKILLSTATESNV
                       DIOCBEGINADDRS DIOCADDADDR DIOCGETADDRS DIOCGETADDR DIOCGETRULESETS
                       DIOCGETRULESET DIOCRCLRTABLES DIOCRADDTABLES DIOCRDELTABLES DIOCRGETTABLES
                       DIOCRGETTSTATS DIOCRCLRTSTATS DIOCRCLRADDRS DIOCRADDADDRS DIOCRDELADDRS
                       DIOCRSETADDRS DIOCRGETADDRS DIOCRGETASTATS DIOCRCLRASTATS DIOCRTSTADDRS
                       DIOCRSETTFLAGS DIOCRINADEFINE DIOCXBEGIN DIOCXCOMMIT DIOCXROLLBACK
                       DIOCCLRSRCNODES DIOCSETHOSTID DIOCIGETIFACES DIOCSETIFFLAG DIOCCLRIFFLAG] %}
        {"{{ name.id }}", lines[{{ name }}]}.should eq({"{{ name.id }}", FreeBSD::PF::IOC::{{ name.id }}})
      {% end %}

      lines["PF_RULESET_TABLE"].should eq(FreeBSD::PF::K::PF_RULESET_TABLE)
      lines["PFTM_MAX"].should eq(LibPF::PFTM_MAX)
      lines["PF_RULE_MAX_LABEL_COUNT"].should eq(LibPF::PF_RULE_MAX_LABELS)
      {% for name in %w[PFR_TFLAG_PERSIST PFR_TFLAG_CONST PFR_TFLAG_ACTIVE PFR_TFLAG_REFERENCED
                       PFR_TFLAG_REFDANCHOR PFR_TFLAG_COUNTERS PFR_FLAG_ADDRSTOO PFR_FLAG_ALLRSETS
                       PFI_IFLAG_SKIP PFRULE_RETURNRST PFRULE_RETURNICMP PFRULE_RETURN PFRULE_NOSYNC
                       PFRULE_SRCTRACK PFRULE_RULESRCTRACK PFRULE_IFBOUND PFRULE_STATESLOPPY PF_FLUSH
                       PF_FLUSH_GLOBAL PFSTATE_SETPRIO PF_PRIO_ZERO
                       PF_POOL_STICKYADDR PF_MATCH PF_RDR PF_BINAT] %}
        {"{{ name.id }}", lines[{{ name }}]}.should eq({"{{ name.id }}", FreeBSD::PF::K::{{ name.id }}.to_u64})
      {% end %}
    ensure
      FileUtils.rm_rf(dir) if dir
    end
  end
end
