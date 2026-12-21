require "./spec_helper"

private alias U = FreeBSD::Unbound
private alias R = FreeBSD::Unbound::Record

describe "FreeBSD::Unbound::Record" do
  it "renders typed records fully qualified" do
    R.a("web.lab.example", "10.0.0.5").to_s.should eq("web.lab.example. 3600 IN A 10.0.0.5")
    R.a("web.lab.example.", "10.0.0.5", 60).to_s.should eq("web.lab.example. 60 IN A 10.0.0.5")
    R.aaaa("web.lab.example", "fd00::5").to_s.should eq("web.lab.example. 3600 IN AAAA fd00::5")
    R.cname("www.lab.example", "web.lab.example").to_s.should eq("www.lab.example. 3600 IN CNAME web.lab.example.")
    R.ns("lab.example", "ns.lab.example").to_s.should eq("lab.example. 3600 IN NS ns.lab.example.")
    R.mx("lab.example", 10, "mail.lab.example").to_s.should eq("lab.example. 3600 IN MX 10 mail.lab.example.")
    R.ptr("5.0.0.10.in-addr.arpa", "web.lab.example").to_s.should eq("5.0.0.10.in-addr.arpa. 3600 IN PTR web.lab.example.")
    R.ptr_for("10.0.0.5", "web.lab.example").to_s.should eq("5.0.0.10.in-addr.arpa. 3600 IN PTR web.lab.example.")
    R.soa("lab.example", "ns.lab.example", "hostmaster.lab.example", 2026122001).to_s
      .should eq("lab.example. 3600 IN SOA ns.lab.example. hostmaster.lab.example. 2026122001 3600 900 604800 300")
  end

  it "escapes TXT strings" do
    R.txt("t.example", "hello world").to_s.should eq(%(t.example. 3600 IN TXT "hello world"))
    R.txt("t.example", [%(say "hi"), "a\\b", "it's"]).rdata.should eq(%("say \\"hi\\"" "a\\\\b" "it\\039s"))
    R.txt("t.example", "tab\there").rdata.should eq(%("tab\\009here"))
    R.txt("t.example", "x\ny").rdata.should_not contain('\n')
    expect_raises(U::InvalidError) { R.txt("t.example", "x" * 256) }
  end

  it "validates names and addresses" do
    expect_raises(U::InvalidError) { R.a("web.lab.example", "::1") }
    expect_raises(U::InvalidError) { R.aaaa("web.lab.example", "10.0.0.5") }
    expect_raises(U::InvalidError) { R.a("web.lab.example", "10.0.0.5 evil") }
    expect_raises(U::InvalidError) { R.a("bad name.example", "10.0.0.5") }
    expect_raises(U::InvalidError) { R.a("x'y.example", "10.0.0.5") }
    expect_raises(U::InvalidError) { R.a("x\".example", "10.0.0.5") }
    expect_raises(U::InvalidError) { R.a("a..example", "10.0.0.5") }
    expect_raises(U::InvalidError) { R.a("#{"a" * 64}.example", "10.0.0.5") }
    expect_raises(U::InvalidError) { R.a("", "10.0.0.5") }
    expect_raises(U::InvalidError) { R.mx("x.example", 70000, "m.example") }
    expect_raises(U::InvalidError) { R.new("x.example", 60, "A", "1.2.3.4'\nlocal-data: 'x") }
  end

  it "refuses an unpaired backslash that would escape the closing quote of local-data" do
    expect_raises(U::InvalidError, /backslash/) { R.new("x.example", 60, "TXT", %("foo\\)) }
    expect_raises(U::InvalidError, /backslash/) { R.parse(%(x.example. 60 IN TXT "a\\\\\\)) }
    # Escape pairs, as made by Record.txt and printed by unbound, stay valid.
    R.new("x.example", 60, "TXT", %("a\\\\")).rdata.should eq(%("a\\\\"))
    R.txt("x.example", "back\\slash\\").to_s.should contain(%(back\\\\slash\\\\"))
  end

  it "allows wildcards and service labels" do
    R.a("*.lab.example", "10.0.0.9").name.should eq("*.lab.example.")
    R.new("_sip._tcp.lab.example", 60, "SRV", "0 5 5060 sip.lab.example.").to_s.should start_with("_sip._tcp.lab.example. 60 IN SRV")
  end

  it "parses list_local_data lines back" do
    record = R.parse("web.lab.example. 3600 IN A 10.0.0.5")
    record.should eq(R.a("web.lab.example", "10.0.0.5"))
    R.parse(%(t.example. 60 IN TXT "a b")).rdata.should eq(%("a b"))
    expect_raises(U::InvalidError) { R.parse("garbage") }
  end
end
