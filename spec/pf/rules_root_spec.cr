require "./spec_helper"

# Root-only (CI). The oracle: every case is loaded twice, once as pf.conf
# text through pfctl(8) and once through the DSL, each into its own anchor.
# Both must give the same kernel rules, and `Rule#to_s` must print what
# `pfctl -sr` / `-sn` prints for them.
private record OracleCase, conf : String, build : Proc(FreeBSD::PF::Definition, Nil)

private def oracle(conf : String, &block : FreeBSD::PF::Definition -> _) : OracleCase
  OracleCase.new(conf, ->(d : FreeBSD::PF::Definition) { block.call(d); nil })
end

private ORACLE_CASES = [
  oracle("pass all", &.pass),
  oracle("block all", &.block),
  oracle("match in all", &.match(:in)),
  oracle("pass in quick on lo0 inet proto tcp from 10.0.0.0/8 to 192.0.2.10 port 22 label \"ssh\"") do |d|
    d.pass :in, quick: true, on: "lo0", family: :inet, proto: :tcp, from: "10.0.0.0/8", to: "192.0.2.10", port: 22, label: "ssh"
  end,
  oracle("block return in log quick on ! lo0 proto tcp from any port > 1023 to <abusers> port 6000:6010") do |d|
    d.block :in, policy: :return, log: true, quick: true, on: "!lo0", proto: :tcp, from_port: "> 1023", to: "<abusers>", port: "6000:6010"
  end,
  oracle("pass out proto udp to port { 53 123 }") do |d|
    d.pass :out, proto: :udp, port: [53, 123]
  end,
  oracle("pass in proto tcp to port 22 keep state (max-src-conn 10, max-src-conn-rate 15/5, overload <bruteforce> flush global)") do |d|
    d.pass(:in, proto: :tcp, port: 22, max_src_conn: 10, max_src_conn_rate: "15/5") { overload "<bruteforce>", flush: :global }
  end,
  oracle("pass in proto tcp to port 80 keep state (max 1000, source-track rule, max-src-nodes 50, if-bound, tcp.established 600)") do |d|
    d.pass(:in, proto: :tcp, port: 80, max_states: 1000, source_track: :rule, max_src_nodes: 50, if_bound: true) do
      timeout "tcp.established", 600
    end
  end,
  oracle("pass in proto tcp to port 443 keep state (no-sync, sloppy)") do |d|
    d.pass :in, proto: :tcp, port: 443, no_sync: true, sloppy: true
  end,
  oracle("pass in proto tcp to port 444 modulate state (no-sync)") do |d|
    d.pass :in, proto: :tcp, port: 444, state: :modulate, no_sync: true
  end,
  oracle("pass in proto tcp to port 25 synproxy state") do |d|
    d.pass :in, proto: :tcp, port: 25, state: :synproxy
  end,
  oracle("pass in proto tcp to port 26 flags any no state") do |d|
    d.pass :in, proto: :tcp, port: 26, flags: :any, state: false
  end,
  oracle("pass in proto tcp to port 27 flags S/FSRA") do |d|
    d.pass :in, proto: :tcp, port: 27, flags: "S/FSRA"
  end,
  oracle("match in all tag FOO") do |d|
    d.match :in, tag: "FOO"
  end,
  oracle("pass in all tagged FOO prio 3 set prio (1, 6) rtable 0") do |d|
    d.pass :in, tagged: "FOO", prio: 3, set_prio: {1, 6}, rtable: 0
  end,
  oracle("pass in all ! tagged FOO") do |d|
    d.pass :in, tagged: "!FOO"
  end,
  oracle("pass out all probability 25%") do |d|
    d.pass :out, probability: 25
  end,
  oracle("pass out log (all) all allow-opts") do |d|
    d.pass :out, log: :all, allow_opts: true
  end,
  oracle("block return-rst in proto tcp to port 23") do |d|
    d.block :in, policy: :return_rst, proto: :tcp, port: 23
  end,
  oracle("block return-icmp in inet proto udp to port 69") do |d|
    d.block :in, policy: :return_icmp, family: :inet, proto: :udp, port: 69
  end,
  oracle("block drop in inet6 proto tcp from 2001:db8::/32 to any port != 443") do |d|
    d.block :in, family: :inet6, proto: :tcp, from: "2001:db8::/32", port: "!= 443"
  end,
  oracle("pass in from (lo0) to (lo0:network)") do |d|
    d.pass :in, from: "(lo0)", to: "(lo0:network)"
  end,
  oracle("pass in from 10.0.0.1 - 10.0.0.9 to ! 10.0.0.0/8") do |d|
    d.pass :in, from: "10.0.0.1 - 10.0.0.9", to: "! 10.0.0.0/8"
  end,
  oracle("block in from no-route to any") do |d|
    d.block :in, from: :no_route
  end,
  oracle("block in from urpf-failed to any") do |d|
    d.block :in, from: :urpf_failed
  end,
  oracle("pass in proto tcp from any port 1 >< 1024 to any port 1:1024") do |d|
    d.pass :in, proto: :tcp, from_port: "1 >< 1024", port: 1..1024
  end,
  oracle("anchor \"sub/*\" in on lo0 all") do |d|
    d.anchor "sub/*", :in, on: "lo0"
  end,
  oracle("pass out route-to (lo0 127.0.0.1) from 10.0.0.1 to any") do |d|
    d.pass :out, route_to: "(lo0 127.0.0.1)", from: "10.0.0.1"
  end,
  oracle("pass in reply-to (lo0 127.0.0.2) proto tcp to port 22") do |d|
    d.pass :in, reply_to: "(lo0 127.0.0.2)", proto: :tcp, port: 22
  end,
  oracle("pass out dup-to (lo0 ::1) all") do |d|
    d.pass :out, dup_to: "(lo0 ::1)"
  end,
  oracle("nat on lo0 from 10.0.0.0/8 to any -> (lo0)") do |d|
    d.nat on: "lo0", from: "10.0.0.0/8", nat_to: "(lo0)"
  end,
  oracle("nat on lo0 inet from 10.1.0.0/16 to any -> 198.51.100.1 static-port") do |d|
    d.nat on: "lo0", family: :inet, from: "10.1.0.0/16", nat_to: "198.51.100.1", static_port: true
  end,
  oracle("nat on lo0 from 10.2.0.0/16 to any -> 198.51.100.2 port 1024:2048") do |d|
    d.nat on: "lo0", from: "10.2.0.0/16", nat_to: "198.51.100.2", nat_port: 1024..2048
  end,
  oracle("nat on lo0 from 10.3.0.0/16 to any -> { 198.51.100.3 198.51.100.4 } round-robin sticky-address") do |d|
    d.nat on: "lo0", from: "10.3.0.0/16", nat_to: ["198.51.100.3", "198.51.100.4"], sticky_address: true
  end,
  oracle("rdr on lo0 proto tcp from any to 198.51.100.1 port 80 -> 10.0.0.5 port 8080") do |d|
    d.rdr on: "lo0", proto: :tcp, to: "198.51.100.1", port: 80, rdr_to: "10.0.0.5", rdr_port: 8080
  end,
  oracle("rdr pass on lo0 proto tcp from any to 198.51.100.1 port 443 -> { 10.0.0.5 10.0.0.6 } round-robin") do |d|
    d.rdr on: "lo0", pass: true, proto: :tcp, to: "198.51.100.1", port: 443, rdr_to: ["10.0.0.5", "10.0.0.6"]
  end,
  oracle("binat on lo0 from 10.0.0.7 to any -> 198.51.100.7") do |d|
    d.binat on: "lo0", from: "10.0.0.7", binat_to: "198.51.100.7"
  end,
  oracle("pass on lo0 from 10.0.0.8 to any binat-to 198.51.100.8") do |d|
    d.pass on: "lo0", from: "10.0.0.8", binat_to: "198.51.100.8"
  end,
  oracle("match on lo0 inet6 proto tcp from 2001:db8::8 port 1000 to any port 80 binat-to 2001:db8:1::8") do |d|
    d.match on: "lo0", family: :inet6, proto: :tcp, from: "2001:db8::8", from_port: 1000, port: 80, binat_to: "2001:db8:1::8"
  end,
  oracle("no nat on lo0 from 10.9.9.9 to any") do |d|
    d.no_nat on: "lo0", from: "10.9.9.9"
  end,
  oracle("no rdr on lo0 proto tcp from 10.9.9.9 to any port 80") do |d|
    d.no_rdr on: "lo0", proto: :tcp, from: "10.9.9.9", port: 80
  end,
  oracle("rdr-anchor \"redirects\" all") do |d|
    d.rdr_anchor "redirects"
  end,
  oracle("nat-anchor \"nats\" on lo0 all") do |d|
    d.nat_anchor "nats", on: "lo0"
  end,
  oracle("pass out on lo0 inet from 10.4.0.0/16 to any nat-to 198.51.100.9") do |d|
    d.pass :out, on: "lo0", family: :inet, from: "10.4.0.0/16", nat_to: "198.51.100.9"
  end,
  oracle("pass out on lo0 inet from 10.5.0.0/16 to any nat-to 198.51.100.10 static-port") do |d|
    d.pass :out, on: "lo0", family: :inet, from: "10.5.0.0/16", nat_to: "198.51.100.10", static_port: true
  end,
  oracle("pass out on lo0 inet from 10.7.0.0/16 to any nat-to 198.51.100.16 port 2000:3000") do |d|
    d.pass :out, on: "lo0", family: :inet, from: "10.7.0.0/16", nat_to: "198.51.100.16", nat_port: 2000..3000
  end,
  oracle("pass in on lo0 inet proto tcp from any to 198.51.100.11 port 80 rdr-to 10.0.0.15 port 8080") do |d|
    d.pass :in, on: "lo0", family: :inet, proto: :tcp, to: "198.51.100.11", port: 80, rdr_to: "10.0.0.15", rdr_port: 8080
  end,
  oracle("match out on lo0 inet from 10.6.0.0/16 to any nat-to { 198.51.100.12 198.51.100.13 } round-robin") do |d|
    d.match :out, on: "lo0", family: :inet, from: "10.6.0.0/16", nat_to: ["198.51.100.12", "198.51.100.13"]
  end,
  oracle("pass in on lo0 inet6 from any to 64:ff9b::/96 af-to inet from 198.51.100.14") do |d|
    d.pass :in, on: "lo0", family: :inet6, to: "64:ff9b::/96", af_to: {:inet, "198.51.100.14"}
  end,
  oracle("pass in on lo0 inet6 from any to 2001:db8:64::/96 af-to inet from 198.51.100.15 to 192.0.2.15") do |d|
    d.pass :in, on: "lo0", family: :inet6, to: "2001:db8:64::/96", af_to: {:inet, "198.51.100.15", "192.0.2.15"}
  end,
  oracle("pass in on lo0 proto tcp to 198.51.100.20 port 80 dnpipe 1") do |d|
    d.pass :in, on: "lo0", proto: :tcp, to: "198.51.100.20", port: 80, dnpipe: 1
  end,
  oracle("pass out on lo0 proto udp dnqueue(2, 3)") do |d|
    d.pass :out, on: "lo0", proto: :udp, dnqueue: {2, 3}
  end,
  oracle("match in on lo0 inet dnpipe(0, 4)") do |d|
    d.match :in, on: "lo0", family: :inet, dnpipe: {0, 4}
  end,
]

# pfctl 15.1 does not print per-rule timeouts (its netlink rule reader does
# not get them), although the kernel keeps them; leave them out of the
# text comparison. The kernel rules are still compared in full.
# pfctl 15.2 also prints the adaptive.start / adaptive.end and src.track
# values it derives, and (since 15.2) the state timeouts themselves.
private TIMEOUT_OPTION = /, (#{(FreeBSD::PF::Timeout::NAMES.keys + %w[src.track adaptive.start adaptive.end]).map { |name| Regex.escape(name) }.join("|")}) \d+/

private def without_timeouts(line : String) : String
  line.gsub(TIMEOUT_OPTION, "")
end

private def pfctl_show(anchor : String) : Array(String)
  (pfcmd("pfctl", "-a", anchor, "-sn").lines + pfcmd("pfctl", "-a", anchor, "-sr").lines).map(&.strip).reject(&.empty?)
end

describe "FreeBSD::PF rules (root)" do
  it "builds exactly the kernel rules pfctl builds, and prints them like pfctl" do
    pending!("requires root") unless PF_ROOT
    failures = [] of String
    ORACLE_CASES.each_with_index do |test, index|
      by_pfctl = "#{PF_TEST_ANCHOR}/oracle_pfctl_#{index}"
      by_dsl = "#{PF_TEST_ANCHOR}/oracle_dsl_#{index}"
      begin
        pfcmd("pfctl", "-a", by_pfctl, "-f", "-", input: test.conf + "\n")
        FreeBSD::PF.load(anchor: by_dsl) { |d| test.build.call(d) }
        theirs = FreeBSD::PF.rules(by_pfctl)
        ours = FreeBSD::PF.rules(by_dsl)
        if theirs != ours
          failures << "#{test.conf.inspect}: kernel rules differ\n  pfctl: #{theirs.map(&.to_s)}\n  dsl:   #{ours.map(&.to_s)}"
        end
        expected = pfctl_show(by_pfctl).map { |line| without_timeouts(line) }.sort!
        printed = theirs.map { |rule| without_timeouts(rule.to_s) }.sort!
        if expected != printed
          failures << "#{test.conf.inspect}: to_s differs from pfctl\n  pfctl: #{expected}\n  to_s:  #{printed}"
        end
        dsl_shown = pfctl_show(by_dsl).map { |line| without_timeouts(line) }.sort!
        if dsl_shown != expected
          failures << "#{test.conf.inspect}: pfctl prints the DSL's rules differently\n  pfctl rules: #{expected}\n  dsl rules:   #{dsl_shown}"
        end
      rescue ex
        failures << "#{test.conf.inspect}: #{ex.class}: #{ex.message}"
      ensure
        FreeBSD::PF.flush(by_pfctl, tables: true) rescue nil
        FreeBSD::PF.flush(by_dsl, tables: true) rescue nil
      end
    end
    fail "#{failures.size} of #{ORACLE_CASES.size} cases failed:\n\n#{failures.join("\n\n")}" unless failures.empty?
  end

  it "loads a rule set with tables and inline anchors atomically and reads it back" do
    pending!("requires root") unless PF_ROOT
    anchor = test_anchor("load")
    definition = FreeBSD::PF.load(anchor: anchor) do
      table "abusers", ["192.0.2.0/24", "!192.0.2.1"], persist: true
      table "web", ["198.51.100.10", "198.51.100.11"]
      block :in, quick: true, from: "<abusers>"
      anchor "inline" do
        pass :in, proto: :tcp, to: "<web>", port: [80, 443]
      end
      nat on: "lo0", from: "10.0.0.0/8", nat_to: "(lo0)"
    end
    rules = FreeBSD::PF.rules(anchor)
    rules.map(&.to_s).sort!.should eq(definition.rules.map(&.to_s).sort!)
    FreeBSD::PF.rules(anchor, ruleset: :nat).map(&.to_s).should eq(["nat on lo0 inet from 10.0.0.0/8 to any -> (lo0) round-robin"])
    FreeBSD::PF.rules("#{anchor}/inline").size.should eq(2)
    FreeBSD::PF.anchors(anchor).should eq(["inline"])
    FreeBSD::PF.anchor_paths(PF_TEST_ANCHOR).should contain("#{anchor}/inline")
    FreeBSD::PF.anchor?(anchor).should be_true
    pfcmd("pfctl", "-a", anchor, "-sr").should contain("anchor \"inline\" all")

    tables = FreeBSD::PF::Table.all(anchor)
    # <web> is not persistent and no rule of this anchor refers to it (only
    # the inline anchor does, which gets its own table), so the kernel drops
    # it when the transaction commits, as it does for pfctl.
    tables.map(&.name).should eq(["abusers"])
    abusers = FreeBSD::PF::Table.find("abusers", anchor: anchor)
    abusers.persist?.should be_true
    abusers.addresses.map(&.to_s).sort!.should eq(["!192.0.2.1", "192.0.2.0/24"])
    abusers.includes?("192.0.2.77").should be_true
    abusers.includes?("192.0.2.1").should be_false
    pfcmd("pfctl", "-a", anchor, "-t", "abusers", "-T", "show").lines.map(&.strip).sort!.should eq(["!192.0.2.1", "192.0.2.0/24"])

    # Loading again replaces everything at once.
    FreeBSD::PF.load(anchor: anchor) { pass :out, proto: :udp, port: 53 }
    FreeBSD::PF.rules(anchor).map(&.to_s).should eq(["pass out proto udp from any to any port = domain keep state"])

    FreeBSD::PF.flush("#{anchor}/inline")
    FreeBSD::PF.flush(anchor, tables: true)
    # The kernel may keep the emptied anchor around; nothing is left in it.
    (FreeBSD::PF.anchor?(anchor) ? FreeBSD::PF.rules(anchor) : [] of FreeBSD::PF::Rule).should be_empty
    FreeBSD::PF::Table.all(anchor).should be_empty
  end

  it "rolls back when the kernel refuses a rule" do
    pending!("requires root") unless PF_ROOT
    anchor = test_anchor("rollback")
    FreeBSD::PF.load(anchor: anchor) { pass :in, proto: :tcp, port: 22 }
    bad = FreeBSD::PF.ruleset do
      pass :out, proto: :udp, port: 53
      pass :out, rtable: 4000 # no such routing table
    end
    expect_raises(FreeBSD::PF::Error) { FreeBSD::PF.load(bad, anchor: anchor) }
    FreeBSD::PF.rules(anchor).map(&.to_s).should eq(["pass in proto tcp from any to any port = ssh flags S/SA keep state"])
    FreeBSD::PF.flush(anchor)
  end

  it "reports counters and clears them" do
    pending!("requires root") unless PF_ROOT
    anchor = test_anchor("counters")
    FreeBSD::PF.load(anchor: anchor) { pass :in, proto: :tcp, port: 22 }
    rule = FreeBSD::PF.rules(anchor).first
    rule.nr.should eq(0)
    rule.evaluations.should eq(0)
    rule.packets.should eq({0_u64, 0_u64})
    FreeBSD::PF.rules(anchor, clear_counters: true).size.should eq(1)
    FreeBSD::PF.clear_rule_counters
    expect_raises(FreeBSD::PF::NotFoundError) { FreeBSD::PF.rules("crpf_no_such_anchor_#{Process.pid}") }
    expect_raises(FreeBSD::PF::NotFoundError) { FreeBSD::PF.anchors("crpf_no_such_anchor_#{Process.pid}") }
    FreeBSD::PF.flush(anchor)
  end

  it "loads Ethernet rules like pfctl and reads them back" do
    pending!("requires root") unless PF_ROOT
    by_pfctl = test_anchor("ether_pfctl")
    by_dsl = test_anchor("ether_dsl")
    conf = <<-CONF
      ether block in quick on lo0 proto 0x0806 from 02:00:00:00:00:01
      ether pass out on lo0 proto 0x0800 l3 to 192.0.2.0/24 tag L2 label "ip"
      ether match to 02:00:00:00:00:00/24 ! tagged L2
      ether pass in on lo0 dnpipe 5
      ether pass out on lo0 dnqueue 6
      CONF
    begin
      pfcmd("pfctl", "-a", by_pfctl, "-f", "-", input: conf + "\n")
      FreeBSD::PF.load(anchor: by_dsl) do
        ether :block, :in, quick: true, on: "lo0", proto: :arp, from: "02:00:00:00:00:01"
        ether :pass, :out, on: "lo0", proto: :ip, l3_to: "192.0.2.0/24", tag: "L2", label: "ip"
        ether :match, to: "02:00:00:00:00:00/24", tagged: "!L2"
        ether :pass, :in, on: "lo0", dnpipe: 5
        ether :pass, :out, on: "lo0", dnqueue: 6
      end
      theirs = FreeBSD::PF.ether_rules(by_pfctl)
      ours = FreeBSD::PF.ether_rules(by_dsl)
      theirs.size.should eq(5)
      theirs[3].dummynet.should eq(FreeBSD::PF::DummynetTarget.pipe(5))
      theirs[4].dummynet.should eq(FreeBSD::PF::DummynetTarget.queue(6))
      ours.should eq(theirs)
      expected = pfcmd("pfctl", "-a", by_pfctl, "-se").lines.map(&.strip).reject(&.empty?)
      theirs.map(&.to_s).should eq(expected)
      pfcmd("pfctl", "-a", by_dsl, "-se").lines.map(&.strip).reject(&.empty?).should eq(expected)
      theirs.all? { |rule| rule.evaluations == 0 }.should be_true

      FreeBSD::PF.flush(by_dsl) # drops the emptied anchor, like other anchors
      expect_raises(FreeBSD::PF::NotFoundError) { FreeBSD::PF.ether_rules(by_dsl) }
    ensure
      FreeBSD::PF.flush(by_pfctl) rescue nil
      FreeBSD::PF.flush(by_dsl) rescue nil
    end
  end

  it "loads Ethernet anchors like pfctl and lists them" do
    pending!("requires root") unless PF_ROOT
    by_pfctl = test_anchor("ethanchor_pfctl")
    by_dsl = test_anchor("ethanchor_dsl")
    conf = <<-CONF
      ether anchor "arp" in on lo0 proto 0x0806 {
        ether block in quick on lo0 proto 0x0806
      }
      ether anchor "named" out quick on lo0
      CONF
    begin
      pfcmd("pfctl", "-a", by_pfctl, "-f", "-", input: conf + "\n")
      FreeBSD::PF.load(anchor: by_dsl) do
        ether_anchor("arp", :in, on: "lo0", proto: :arp) { ether :block, :in, quick: true, on: "lo0", proto: :arp }
        ether_anchor "named", :out, quick: true, on: "lo0"
      end
      ours = FreeBSD::PF.ether_rules(by_dsl)
      ours.should eq(FreeBSD::PF.ether_rules(by_pfctl))
      ours.map(&.anchor_call).should eq(["arp", "named"])
      FreeBSD::PF.ether_rules("#{by_dsl}/arp").should eq(FreeBSD::PF.ether_rules("#{by_pfctl}/arp"))
      FreeBSD::PF.ether_anchors(by_dsl).sort.should eq(["arp", "named"])
      FreeBSD::PF.ether_anchors.should contain(PF_TEST_ANCHOR)
      expect_raises(FreeBSD::PF::NotFoundError) { FreeBSD::PF.ether_anchors("#{by_dsl}/nope") }
    ensure
      {by_pfctl, by_dsl}.each do |anchor|
        FreeBSD::PF.flush(anchor) rescue nil
        FreeBSD::PF.flush("#{anchor}/arp") rescue nil
      end
    end
  end

  it "maps a network with binat-to address by address" do
    pending!("requires root") unless PF_ROOT
    anchor = test_anchor("binat_net")
    definition = FreeBSD::PF.load(anchor: anchor) { pass on: "lo0", from: "10.0.8.0/24", binat_to: "198.51.100.0/24" }
    FreeBSD::PF.rules(anchor).should eq(definition.rules)
  ensure
    FreeBSD::PF.flush(anchor) if anchor && PF_ROOT
  end
end
