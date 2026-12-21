require "./spec_helper"

private alias U = FreeBSD::Unbound

private def lab_zone : U::Zone
  zone = U::Zone.new("lab.example", U::ZoneType::Static)
  zone << U::Record.soa("lab.example", "ns.lab.example", "hostmaster.lab.example", 1)
  zone << U::Record.ns("lab.example", "ns.lab.example")
  zone << U::Record.a("ns.lab.example", "10.0.0.1")
  zone << U::Record.a("web.lab.example", "10.0.0.5")
  zone << U::Record.txt("web.lab.example", %(it's "x"))
  zone
end

describe "FreeBSD::Unbound::Zone" do
  it "renders local-zone and local-data lines" do
    lab_zone.render.should eq([
      %(local-zone: "lab.example." static),
      %(local-data: 'lab.example. 3600 IN SOA ns.lab.example. hostmaster.lab.example. 1 3600 900 604800 300'),
      %(local-data: 'lab.example. 3600 IN NS ns.lab.example.'),
      %(local-data: 'ns.lab.example. 3600 IN A 10.0.0.1'),
      %(local-data: 'web.lab.example. 3600 IN A 10.0.0.5'),
      %(local-data: 'web.lab.example. 3600 IN TXT "it\\039s \\"x\\""'),
      "",
    ].join('\n'))
  end

  it "knows the type keywords" do
    U::ZoneType::TypeTransparent.keyword.should eq("type_transparent")
    U::ZoneType::AlwaysNxdomain.keyword.should eq("always_nxdomain")
    U::ZoneType.parse_keyword("inform_deny").should eq(U::ZoneType::InformDeny)
    U::ZoneType.parse_keyword("static").should eq(U::ZoneType::Static)
    expect_raises(U::InvalidError) { U::ZoneType.parse_keyword("bogus") }
  end

  it "adds, sets and deletes records" do
    zone = U::Zone.new("lab.example")
    zone << U::Record.a("a.lab.example", "10.0.0.1") << U::Record.a("a.lab.example", "10.0.0.1")
    zone.records.size.should eq(1)
    zone << U::Record.aaaa("a.lab.example", "fd00::1")
    zone.set(U::Record.a("a.lab.example", "10.0.0.2"))
    zone.records.map(&.to_s).should eq(["a.lab.example. 3600 IN AAAA fd00::1", "a.lab.example. 3600 IN A 10.0.0.2"])
    zone.delete("A.lab.example", "aaaa")
    zone.records.size.should eq(1)
    zone.delete("a.lab.example")
    zone.records.should be_empty
  end

  it "persists only when the content changes" do
    dir = File.tempname("crunbound_persist")
    Dir.mkdir_p(dir)
    path = File.join(dir, "lab.conf")
    begin
      zone = lab_zone
      zone.persist(path).should be_true
      File.read(path).should start_with("# Managed by freebsd.cr")
      File.read(path).should contain("server:\n    local-zone: \"lab.example.\" static\n    local-data: ")
      info = File.info(path)
      zone.persist(path).should be_false
      File.info(path).modification_time.should eq(info.modification_time)
      zone << U::Record.a("db.lab.example", "10.0.0.6")
      zone.persist(path).should be_true
      File.read(path).should contain("db.lab.example. 3600 IN A 10.0.0.6")
      File.info(path).permissions.should eq(File::Permissions.new(0o644))
    ensure
      FileUtils.rm_rf(dir)
    end
  end
end

describe "FreeBSD::Unbound::Config" do
  it "renders server, zones, forward and stub zones" do
    config = U::Config.new
    config.interface("127.0.0.1").interface("10.0.0.1@53")
    config.access_control("10.0.0.0/24", "allow").access_control("0.0.0.0/0", "refuse")
    config.option("do-ip6", false).option("cache-min-ttl", 30)
    zone = U::Zone.new("0.0.10.in-addr.arpa")
    zone << U::Record.ptr_for("10.0.0.5", "web.lab.example")
    config << zone
    config << U::ForwardZone.new(".", ["9.9.9.9@853#dns.quad9.net"], first: true, tls: true)
    config << U::StubZone.new("corp.example", ["10.9.0.1", "10.9.0.2"])
    config.render.should eq([
      "# Managed by freebsd.cr (FreeBSD::Unbound); do not edit.",
      "server:",
      "    interface: 127.0.0.1",
      "    interface: 10.0.0.1@53",
      "    access-control: 10.0.0.0/24 allow",
      "    access-control: 0.0.0.0/0 refuse",
      "    do-ip6: no",
      "    cache-min-ttl: 30",
      %(    local-zone: "0.0.10.in-addr.arpa." static),
      %(    local-data: '5.0.0.10.in-addr.arpa. 3600 IN PTR web.lab.example.'),
      "",
      "forward-zone:",
      %(    name: "."),
      "    forward-addr: 9.9.9.9@853#dns.quad9.net",
      "    forward-first: yes",
      "    forward-tls-upstream: yes",
      "",
      "stub-zone:",
      %(    name: "corp.example."),
      "    stub-addr: 10.9.0.1",
      "    stub-addr: 10.9.0.2",
      "",
    ].join('\n'))
  end

  it "renders just a header when empty" do
    U::Config.new.render.should eq(U::Config::HEADER)
  end

  it "rejects values that could break the config" do
    config = U::Config.new
    expect_raises(U::InvalidError) { config.interface("1.2.3.4\nserver:") }
    expect_raises(U::InvalidError) { config.interface("") }
    expect_raises(U::InvalidError) { config.access_control("10.0.0.0/8", "permit") }
    expect_raises(U::InvalidError) { config.option("Bad Name", "x") }
    expect_raises(U::InvalidError) { config.option("do-ip6", %(no"\ninclude: "/etc/passwd)) }
    expect_raises(U::InvalidError) { U::ForwardZone.new(".", [] of String) }
    expect_raises(U::InvalidError) { U::StubZone.new("x.example", ["1.2.3.4\nfoo"]) }
  end

  it "refuses options that load files or code unless unsafe: true" do
    %w[include include-toplevel module-config python-script dynlib-file chroot directory username
      pidfile logfile auto-trust-anchor-file trust-anchor-file control-interface control-use-cert
      server-key-file tls-service-key domain-insecure val-permissive-mode dnstap-socket-path].each do |name|
      config = U::Config.new
      expect_raises(U::UnsafeOptionError) { config.option(name, "x") }
      config.options.should be_empty
      config.option(name, "x", unsafe: true)
      config.render.should contain("    #{name}: x\n")
    end
  end

  it "still accepts ordinary options" do
    config = U::Config.new
    config.option("do-ip6", false).option("cache-min-ttl", 30).option("private-address", "10.0.0.0/8")
    config.options.size.should eq(3)
  end

  it "writes only when changed" do
    dir = File.tempname("crunbound_conf")
    Dir.mkdir_p(dir)
    path = File.join(dir, "a.conf")
    begin
      config = U::Config.new.interface("127.0.0.1")
      config.write(path).should be_true
      config.write(path).should be_false
      File.read(path).should eq(config.render)
      config.option("do-ip6", false).write(path).should be_true
    ensure
      FileUtils.rm_rf(dir)
    end
  end
end
