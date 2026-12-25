require "./spec_helper"

private def pf_problems(& : FreeBSD::PF::Definition ->) : String
  definition = FreeBSD::PF::Definition.new
  yield definition
  definition.all_problems.join("\n")
end

private def rules(&block : FreeBSD::PF::Definition ->) : Array(String)
  FreeBSD::PF.ruleset { |d| block.call(d) }.rules.map(&.to_s)
end

private def problems(&block : FreeBSD::PF::Definition ->) : String
  FreeBSD::PF.ruleset { |d| block.call(d) }
  ""
rescue ex : FreeBSD::PF::RuleError
  ex.message || ""
end

describe "FreeBSD::PF rule DSL" do
  it "applies pfctl's defaults" do
    rules(&.pass).should eq(["pass all flags S/SA keep state"])
    rules(&.block).should eq(["block drop all"])
    rules(&.match(:in)).should eq(["match in all"])
    rules(&.pass(:in, proto: :udp)).should eq(["pass in proto udp all keep state"])
    rules(&.pass(:out, proto: :tcp, state: false)).should eq(["pass out proto tcp all no state"])
    rules(&.pass(proto: :icmp, state: :modulate)).should eq(["pass proto icmp all keep state"])
    rules(&.pass(proto: :tcp, state: :synproxy)).should eq(["pass proto tcp all flags S/SA synproxy state"])
    rules(&.pass(proto: :tcp, flags: :any)).should eq(["pass proto tcp all flags any keep state"])
  end

  it "writes rules like pfctl prints them" do
    rules do |d|
      d.pass :in, quick: true, on: "em0", proto: :tcp, to: "192.0.2.10", port: 22, label: "ssh"
    end.should eq(["pass in quick on em0 inet proto tcp from any to 192.0.2.10 port = ssh flags S/SA keep state label \"ssh\""])

    rules do |d|
      d.block :in, log: true, quick: true, on: "!em1", from: ["10.0.0.0/8", "<abusers>"]
    end.should eq([
      "block drop in log quick on ! em1 inet from 10.0.0.0/8 to any",
      "block drop in log quick on ! em1 from <abusers> to any",
    ])

    rules do |d|
      d.block :in, policy: :return, proto: :tcp, from_port: "> 1023", to: "(em0)", port: "6000:6010"
    end.should eq(["block return in proto tcp from any port > 1023 to (em0) port 6000:6010"])

    rules(&.pass(:in, family: :inet6, proto: :tcp, port: 443)).should eq(["pass in inet6 proto tcp from any to any port = https flags S/SA keep state"])
  end

  it "takes options in a block" do
    rules do |d|
      d.pass :in do
        proto :tcp
        to "(em0)", port: 22
        max_src_conn 10
        max_src_conn_rate "15/5"
        overload "<bruteforce>", flush: :global
      end
    end.should eq(["pass in proto tcp from any to (em0) port = ssh flags S/SA keep state (source-track rule, max-src-conn 10, max-src-conn-rate 15/5, overload <bruteforce> flush global, src.track 5)"])
  end

  it "expands lists like pfctl" do
    expanded = rules do |d|
      d.pass :in, on: ["em0", "em1"], proto: [:tcp, :udp], port: [53, "domain"]
    end
    expanded.size.should eq(8)
    expanded.first.should eq("pass in on em0 proto tcp from any to any port = domain flags S/SA keep state")
    expanded.last.should eq("pass in on em1 proto udp from any to any port = domain keep state")
  end

  it "skips address combinations of the wrong family" do
    rules do |d|
      d.pass :out, from: ["10.0.0.1", "2001:db8::1"], to: "192.0.2.1"
    end.should eq(["pass out inet from 10.0.0.1 to 192.0.2.1 flags S/SA keep state"])
    problems(&.pass(family: :inet6, to: "192.0.2.1")).should contain("no combination")
  end

  it "builds translation rules" do
    rules do |d|
      d.nat on: "em0", from: "10.0.0.0/8", nat_to: "(em0)"
      d.nat on: "em0", from: "10.1.0.0/16", nat_to: "198.51.100.1", static_port: true
      d.nat on: "em0", from: "10.2.0.0/16", nat_to: "198.51.100.2", nat_port: 1024..2048
      d.rdr on: "em0", proto: :tcp, to: "198.51.100.1", port: 80, rdr_to: "10.0.0.5", rdr_port: 8080
      d.rdr on: "em0", proto: :tcp, to: "198.51.100.1", port: 443, rdr_to: ["10.0.0.5", "10.0.0.6"]
      d.binat on: "em0", from: "10.0.0.7", binat_to: "198.51.100.7"
      d.no_nat on: "em0", from: "10.9.9.9"
    end.should eq([
      "nat on em0 inet from 10.0.0.0/8 to any -> (em0) round-robin",
      "nat on em0 inet from 10.1.0.0/16 to any -> 198.51.100.1 static-port",
      "nat on em0 inet from 10.2.0.0/16 to any -> 198.51.100.2 port 1024:2048",
      "rdr on em0 inet proto tcp from any to 198.51.100.1 port = http -> 10.0.0.5 port 8080",
      "rdr on em0 inet proto tcp from any to 198.51.100.1 port = https -> { 10.0.0.5, 10.0.0.6 } round-robin",
      "binat on em0 inet from 10.0.0.7 to any -> 198.51.100.7",
      "no nat on em0 inet from 10.9.9.9 to any",
    ])
  end

  it "builds route-to, reply-to and dup-to rules" do
    rules do |d|
      d.pass :out, route_to: "(em1 192.0.2.1)", from: "10.0.0.0/8"
      d.pass :in, reply_to: "(em1 192.0.2.1)", proto: :tcp, port: 22
      d.pass :out, dup_to: "(em2 2001:db8::1)"
    end.should eq([
      "pass out route-to (em1 192.0.2.1) inet from 10.0.0.0/8 to any flags S/SA keep state",
      "pass in reply-to (em1 192.0.2.1) inet proto tcp from any to any port = ssh flags S/SA keep state",
      "pass out dup-to (em2 2001:db8::1) inet6 all flags S/SA keep state",
    ])
  end

  it "builds anchors, tables and filter options" do
    definition = FreeBSD::PF.ruleset do
      table "abusers", ["192.0.2.0/24", "!192.0.2.1"], persist: true
      anchor "web/*", :in, on: "em0"
      anchor "inline" do
        pass :in, proto: :tcp, port: 80
      end
      rdr_anchor "redirects"
      pass :out, tag: "OUT", rtable: 1, prio: 0, probability: 25, allow_opts: true
      pass :in, tagged: "!OUT", set_prio: {1, 6}, state: true, sloppy: true, if_bound: true
      pass(:in, log: :all, max_states: 100) { timeout "tcp.established", 600 }
    end
    definition.tables.map(&.name).should eq(["abusers"])
    definition.anchors.keys.should eq(["inline"])
    definition.anchors["inline"].rules.map(&.to_s).should eq(["pass in proto tcp from any to any port = http flags S/SA keep state"])
    lines = definition.rules.map(&.to_s)
    lines[0].should eq("anchor \"web/*\" in on em0 all")
    lines[1].should eq("anchor \"inline\" all")
    lines[2].should eq("rdr-anchor \"redirects\" all")
    lines[3].should eq("pass out all flags S/SA prio 0 keep state probability 25% allow-opts tag OUT rtable 1")
    lines[5].should eq("pass in log (all) all flags S/SA keep state (max 100, tcp.established 600, adaptive.start 60, adaptive.end 120)")
    lines[4].should eq("pass in all flags S/SA set ( prio(1, 6) ) keep state (if-bound, sloppy) ! tagged OUT")
    definition.to_s.should start_with("table <abusers> persist { 192.0.2.0/24 !192.0.2.1 }\n")
  end

  it "computes the state option side effects pfctl adds" do
    rule = FreeBSD::PF.ruleset(&.pass(:in, max_states: 1000)).rules.first
    rule.timeouts[FreeBSD::PF::Timeout::ADAPTIVE_START].should eq(600)
    rule.timeouts[FreeBSD::PF::Timeout::ADAPTIVE_END].should eq(1200)
    rule.to_s.should eq("pass in all flags S/SA keep state (max 1000, adaptive.start 600, adaptive.end 1200)")
    rule = FreeBSD::PF.ruleset(&.pass(:in, max_src_states: 5)).rules.first
    rule.source_track.global?.should be_true
    rule = FreeBSD::PF.ruleset(&.block(:in, policy: :return)).rules.first
    rule.return_icmp.should eq((3 << 8) | 3)
    rule = FreeBSD::PF.ruleset(&.block(:in, policy: :return_icmp, family: :inet6)).rules.first
    rule.to_s.should eq("block return-icmp6(port-unr) in inet6 all")
  end

  it "collects every problem before anything is loaded" do
    message = problems do |d|
      d.pass :in, port: 22
      d.pass :in, proto: :udp, flags: "S/SA"
      d.nat on: "em0", from: "10.0.0.0/8"
      d.rdr direction: :in, on: "em0", rdr_to: "10.0.0.1"
      d.block :out, route_to: "(em1 192.0.2.1)"
      d.pass route_to: "em1"
      d.pass :in, to: "em0"
      d.pass :in, prio: 9
      d.pass :out, route_to: ["(em1 192.0.2.1)", "(em2 192.0.2.2)"]
      d.pass :in, proto: :tcp, state: :modulate, sloppy: true
    end
    message.should contain("pass: a port needs proto tcp, udp or sctp")
    message.should contain("pass: flags only apply to tcp")
    message.should contain("nat: needs a target (nat_to)")
    message.should contain("rdr: a translation rule has no direction")
    message.should contain("block: a block rule does not route")
    message.should contain("pass: routing needs a direction (in or out)")
    message.should contain("write interface addresses as \"(em0)\"")
    message.should contain("pass: prio must be 0..7")
    message.should contain("route_to, reply_to and dup_to take one target")
    message.should contain("sloppy state matching cannot be used")
    expect_raises(FreeBSD::PF::RuleError) { FreeBSD::PF.ruleset(&.pass(:in, port: 22)) }
  end

  it "round-trips rules through pf's netlink rule attributes" do
    definition = FreeBSD::PF.ruleset do
      pass :in, quick: true, on: "em0", proto: :tcp, from: "!10.0.0.0/8", to: "<web>", port: [80, 443],
        label: "web", max_src_conn: 20, overload: "<abusers>", tag: "WEB", rtable: 2
      block :out, policy: :return_rst, proto: :tcp, from_port: 1024..65535
      nat on: "em0", from: "10.0.0.0/8", nat_to: "198.51.100.1", nat_port: 50000..60000
      match :in, set_prio: 3, log: true
      pass :out, on: "em0", family: :inet, from: "10.0.0.0/8", nat_to: "198.51.100.1"
      pass :in, on: "em0", proto: :tcp, family: :inet, to: "198.51.100.1", port: 80, rdr_to: "10.0.0.5", rdr_port: 8080
      pass :in, on: "em0", family: :inet6, to: "64:ff9b::/96", af_to: {:inet, "198.51.100.1"}
      pass :out, on: "em0", proto: :tcp, family: :inet, route_to: "(em1 192.0.2.1)"
      pass :in, on: "em0", proto: :tcp, dnpipe: {1, 2}
      match :out, dnqueue: 7
    end
    definition.rules.each do |rule|
      io = IO::Memory.new
      rule.to_nl(io)
      decoded = FreeBSD::PF::Rule.from_nl(FreeBSD::Netlink.parse_attrs(io.to_slice))
      # pool addresses travel separately (PFNL_CMD_ADD_ADDR)
      decoded.kernel_read_pools.zip(rule.kernel_read_pools) { |(_, mine), (_, theirs)| mine.addresses = theirs.addresses }
      decoded.should eq(rule)
      decoded.to_s.should eq(rule.to_s)
    end
  end

  it "prints nat-to, rdr-to and af-to of filter rules like pfctl" do
    rules = FreeBSD::PF.ruleset do
      pass :out, on: "em0", family: :inet, from: "10.0.0.0/8", nat_to: "198.51.100.1", static_port: true
      pass :in, on: "em0", proto: :tcp, family: :inet, to: "198.51.100.1", port: 80, rdr_to: "10.0.0.5", rdr_port: 8080
      pass :in, on: "em0", family: :inet6, to: "2001:db8::/96", af_to: {:inet, "198.51.100.1", "192.0.2.10"}
      match :out, on: "em0", family: :inet, nat_to: ["198.51.100.1", "198.51.100.2"]
    end.rules.map(&.to_s)
    rules.should eq([
      "pass out on em0 inet from 10.0.0.0/8 to any flags S/SA keep state nat-to 198.51.100.1 static-port",
      "pass in on em0 inet proto tcp from any to 198.51.100.1 port = http flags S/SA keep state rdr-to 10.0.0.5 port 8080",
      "pass in on em0 inet6 from any to 2001:db8::/96 flags S/SA keep state af-to inet from 198.51.100.1 to 192.0.2.10",
      "match out on em0 inet all nat-to { 198.51.100.1, 198.51.100.2 } round-robin",
    ])
  end

  it "expands binat-to of a filter rule into a nat-to and an rdr-to rule like pfctl" do
    FreeBSD::PF.ruleset do
      pass on: "em0", from: "10.0.0.2", binat_to: "192.0.2.5"
      pass quick: true, on: "em0", proto: :tcp, from: "10.0.0.2", to: "198.51.100.0/24", port: 80, binat_to: "192.0.2.5", tag: "T"
      match on: "em0", from: "10.0.0.0/24", binat_to: "192.0.2.0/24"
    end.rules.map(&.to_s).should eq([
      "pass out on em0 inet from 10.0.0.2 to any flags S/SA keep state nat-to 192.0.2.5 static-port",
      "pass in on em0 inet from any to 192.0.2.5 flags S/SA keep state rdr-to 10.0.0.2",
      "pass out quick on em0 inet proto tcp from 10.0.0.2 to 198.51.100.0/24 port = http flags S/SA keep state tag T nat-to 192.0.2.5 static-port",
      "pass in quick on em0 inet proto tcp from 198.51.100.0/24 port = http to 192.0.2.5 flags S/SA keep state tag T rdr-to 10.0.0.2",
      "match out on em0 inet from 10.0.0.0/24 to any nat-to 192.0.2.0/24 bitmask static-port",
      "match in on em0 inet from any to 192.0.2.0/24 rdr-to 10.0.0.0/24 bitmask",
    ])
  end

  it "rejects translation options where pf does not take them" do
    pf_problems(&.block(:out, nat_to: "198.51.100.1")).should contain("a block rule does not translate")
    pf_problems(&.pass(:in, af_to: {:inet, "198.51.100.1"})).should contain("af_to needs the rule's family")
    pf_problems(&.pass(:in, family: :inet, af_to: {:inet, "198.51.100.1"})).should contain("other address family")
    pf_problems(&.match(:in, family: :inet6, af_to: {:inet, "198.51.100.1"})).should contain("not supported on match rules")
    pf_problems(&.pass(:in, family: :inet6, af_to: {:inet, "2001:db8::1"})).should contain("target address family")
    pf_problems(&.pass(:out, static_port: true)).should contain("static_port needs nat_to")
    pf_problems(&.pass(:out, from: "10.0.0.1", binat_to: "198.51.100.1")).should contain("give no direction")
    pf_problems(&.pass(binat_to: "198.51.100.1")).should contain("maps one from address")
    pf_problems(&.pass(from: ["10.0.0.1", "10.0.0.2"], binat_to: "198.51.100.1")).should contain("maps one from address")
    pf_problems(&.pass(from: "10.0.0.1", binat_to: ["198.51.100.1", "198.51.100.2"])).should contain("maps one from address")
    pf_problems(&.pass(from: "10.0.0.0/24", binat_to: "198.51.100.1")).should contain("two networks of the same size")
    pf_problems(&.pass(from: "10.0.0.1", binat_to: "2001:db8::1")).should contain("the same family")
    pf_problems(&.pass(from: "!10.0.0.1", binat_to: "198.51.100.1")).should contain("on both sides")
    pf_problems(&.pass(from: "<jails>", binat_to: "198.51.100.1")).should contain("on both sides")
    pf_problems(&.pass(from: "10.0.0.1", binat_to: "(em0)")).should contain("on both sides")
    pf_problems(&.pass(from: "10.0.0.1", binat_to: "198.51.100.1", static_port: true)).should contain("takes no ports")
    pf_problems(&.pass(from: "10.0.0.1", binat_to: "198.51.100.1", nat_to: "198.51.100.2")).should contain("cannot be used with nat_to")
    pf_problems(&.block(from: "10.0.0.1", binat_to: "198.51.100.1")).should contain("does not translate")
  end

  it "sends packets to dummynet pipes and queues like pfctl" do
    rules do |d|
      d.pass :in, on: "em0", proto: :tcp, port: 80, dnpipe: 1
      d.pass :out, on: "em0", dnpipe: {1, 2}
      d.match :in, label: "shaped", dnqueue: {0, 3}
      d.block :in, dnqueue: 4
    end.should eq([
      "pass in on em0 proto tcp from any to any port = http flags S/SA keep state dnpipe 1",
      "pass out on em0 all flags S/SA keep state dnpipe(1, 2)",
      "match in all label \"shaped\" dnqueue(0, 3)",
      "block drop in all dnqueue 4",
    ])
    FreeBSD::PF::DummynetTarget.pipe(1).flags.should eq(0x40)
    FreeBSD::PF::DummynetTarget.queue(1, 2).flags.should eq(0x80)
    FreeBSD::PF::DummynetTarget.from_kernel(0, 0, 0x40).should be_nil
    FreeBSD::PF::DummynetTarget.from_kernel(3, 0, 0x80).should eq(FreeBSD::PF::DummynetTarget.queue(3))
    pf_problems(&.nat(on: "em0", nat_to: "198.51.100.1", dnpipe: 1)).should contain("dnpipe and dnqueue are for filter rules")
    pf_problems(&.pass(dnpipe: 70000)).should contain("dummynet numbers must be 0..65535")
    pf_problems(&.pass(dnpipe: 0)).should contain("need a number")
    pf_problems(&.pass(dnpipe: 1, dnqueue: 2)).should contain("give dnpipe or dnqueue once")
  end
end
