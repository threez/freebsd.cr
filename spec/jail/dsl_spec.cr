require "./spec_helper"

describe FreeBSD::Jail::Spec do
  it "records directives as jail(8) parameters" do
    spec = FreeBSD::Jail.spec("web") do
      path "/jails/web"
      hostname "web.example.org"
      domainname "example.org"
      ip4 "192.0.2.10", Socket::IPAddress.new("192.0.2.11", 0)
      ip6 :disable
      vnet
      securelevel 3
      enforce_statfs 2
      devfs_ruleset 4
      children max: 2
      allow :raw_sockets, :mount, :mount_devfs, "mount.zfs"
      deny :set_hostname
      sysvshm
      sysvmsg :inherit
      meta "role", "web"
      env "tier", nil
      persist false
      param "allow.mlock", true
    end

    spec.name.should eq("web")
    spec.to_h.should eq({
      "name"               => "web",
      "path"               => "/jails/web",
      "host.hostname"      => "web.example.org",
      "host.domainname"    => "example.org",
      "ip4.addr"           => "192.0.2.10,192.0.2.11",
      "ip6"                => "disable",
      "vnet"               => "new",
      "securelevel"        => "3",
      "enforce_statfs"     => "2",
      "devfs_ruleset"      => "4",
      "children.max"       => "2",
      "allow.raw_sockets"  => "true",
      "allow.mount"        => "true",
      "allow.mount.devfs"  => "true",
      "allow.mount.zfs"    => "true",
      "allow.set_hostname" => "false",
      "sysvshm"            => "new",
      "sysvmsg"            => "inherit",
      "meta.role"          => "web",
      "env.tier"           => nil,
      "persist"            => "false",
      "allow.mlock"        => "true",
    })
  end

  it "records vnet interfaces and routes without touching params" do
    spec = FreeBSD::Jail.spec("netjail") do
      path "/"
      loopback
      vnet_interface "epair0b" do
        address "192.0.2.2/24"
        up
      end
      vnet_interface "epair1b"
      default_route "192.0.2.1"
      route "10.0.0.0/8", via: "192.0.2.254"
      routes { blackhole "203.0.113.0/24" }
    end
    spec.vnet_interfaces.should eq(["epair0b", "epair1b"])
    spec.route_entries.map(&.destination).should eq(["default", "10.0.0.0/8", "203.0.113.0/24"])
    # `vnet` is added at creation time, not recorded as a directive.
    spec.has_key?("vnet").should be_false
  end

  it "records mac_do rules and mode" do
    spec = FreeBSD::Jail.spec("mdo") do
      mac_do " uid=1001 > uid=0 ; gid=0>uid=0,gid=*"
    end
    spec["mac.do.rules"].should eq("uid=1001>uid=0;gid=0>uid=0,gid=*")
    built = FreeBSD::Jail.spec { mac_do FreeBSD::MAC::Do.build { allow uid: 7, to: :any }; mac_do :inherit }
    built["mac.do.rules"].should eq("uid=7>any")
    built["mac.do"].should eq("inherit")
    expect_raises(FreeBSD::MAC::InvalidError) { FreeBSD::Jail.spec { mac_do "uid=root>uid=0" } }
  end

  it "lets a later directive replace an earlier one" do
    spec = FreeBSD::Jail.spec do
      hostname "a"
      ip4 :inherit
      hostname "b"
    end
    spec.name.should be_nil
    spec.params.should eq([{"ip4", "inherit"}, {"host.hostname", "b"}])
    spec["host.hostname"].should eq("b")
    spec.has_key?("path").should be_false
  end

  it "keeps the caller's methods and locals reachable inside the block" do
    root = "/jails/x"
    spec = FreeBSD::Jail.spec("x") { path root }
    spec["path"].should eq("/jails/x")
  end

  it_on_capsicum "rejects unknown param names before touching any jail" do
    expect_raises(FreeBSD::Jail::UnknownParamError) do
      FreeBSD::Jail.create(test_jail_name("dsl")) do
        path "/"
        param "no.such.param", 1
      end
    end
  end

  it_on_capsicum "refuses to create without root" do
    next if JAIL_ROOT
    expect_raises(FreeBSD::Jail::PermissionError) do
      FreeBSD::Jail.create(test_jail_name("dsl"), owning: true) { path "/" }
    end
    expect_raises(FreeBSD::Jail::PermissionError) do
      FreeBSD::Jail.with(FreeBSD::Jail.spec(test_jail_name("dsl")) { path "/" }) { }
    end
  end

  it_on_capsicum "returns nil when opening a missing jail" do
    FreeBSD::Jail.open(test_jail_name("missing")).should be_nil
    if JAIL_ROOT
      FreeBSD::Jail.open(999_999, owning: true).should be_nil
    else
      # owning descriptors need privilege
      expect_raises(FreeBSD::Jail::PermissionError) { FreeBSD::Jail.open(999_999, owning: true) }
    end
  end
end

# Root-only (CI): the DSL and jail descriptors against real jails.
describe "FreeBSD::Jail DSL and descriptors (root)" do
  it "creates and updates a jail with the DSL" do
    pending!("requires root") unless JAIL_ROOT
    name = test_jail_name("dsl")
    jail = FreeBSD::Jail.create(name) do
      path "/"
      hostname "dsl.test"
      ip4 "192.0.2.20"
      securelevel 1
      deny :raw_sockets
      meta "role", "test"
    end
    begin
      jail.descriptor.should be_nil
      jail.persist?.should be_true
      jail.hostname.should eq("dsl.test")
      jail.ip4.should eq(["192.0.2.20"])
      jail["securelevel"].should eq("1")
      jail["allow.raw_sockets"].should eq("false")
      jail["meta.role"].should eq("test")

      jail.update do
        hostname "dsl2.test"
        allow :raw_sockets
      end
      jail.hostname.should eq("dsl2.test")
      jail["allow.raw_sockets"].should eq("true")

      FreeBSD::Jail.update(name) { securelevel 2 }
      jail["securelevel"].should eq("2")
    ensure
      jail.remove
    end
  end

  it "operates through a jail descriptor" do
    pending!("requires root") unless JAIL_ROOT
    name = test_jail_name("desc")
    jail = FreeBSD::Jail.create(name, descriptor: true) do
      path "/"
      hostname "desc.test"
    end
    begin
      desc = jail.descriptor || fail "no descriptor"
      desc.owning?.should be_false
      jail.owning?.should be_false
      (LibC.fcntl(desc.fd, LibC::F_GETFD) & LibC::FD_CLOEXEC).should_not eq(0)

      jail.hostname.should eq("desc.test")
      jail.update(securelevel: 1)
      jail["securelevel"].should eq("1")
      jail.exists?.should be_true

      captured = IO::Memory.new
      jail.run("/bin/hostname", output: captured).success?.should be_true
      captured.to_s.should eq("desc.test\n")

      pd = jail.fork { System.hostname == "desc.test" ? 0 : 1 }
      (pd.wait || fail "no status").exit_code.should eq(0)
      pd.close
    ensure
      jail.remove
    end
    jail.descriptor.try(&.closed?).should be_true
    FreeBSD::Jail.find(name).should be_nil
  end

  it "keeps the jail when a non-owning descriptor is closed" do
    pending!("requires root") unless JAIL_ROOT
    with_test_jail("open") do |jail|
      opened = FreeBSD::Jail.open(jail.name) || fail "jail not found"
      opened.jid.should eq(jail.jid)
      opened.hostname.should eq(jail.hostname)
      opened.close
      jail.exists?.should be_true
      expect_raises(FreeBSD::Jail::Error, /closed/) { opened.hostname }
    end
  end

  it "removes the jail when an owning descriptor is closed" do
    pending!("requires root") unless JAIL_ROOT
    name = test_jail_name("own")
    FreeBSD::Jail.create(name: name, path: "/")
    owner = FreeBSD::Jail.open(name, owning: true) || fail "jail not found"
    owner.owning?.should be_true
    owner.close
    FreeBSD::Jail.find(name).should be_nil
  end

  it "scopes an ephemeral jail to a block with Jail.with" do
    pending!("requires root") unless JAIL_ROOT
    name = test_jail_name("with")
    spec = FreeBSD::Jail.spec(name) do
      path "/"
      hostname "with.test"
    end

    result = FreeBSD::Jail.with(spec) do |jail|
      jail.owning?.should be_true
      captured = IO::Memory.new
      jail.run("hostname", output: captured)
      captured.to_s.chomp
    end
    result.should eq("with.test")
    FreeBSD::Jail.find(name).should be_nil

    # Also when the block raises, and with plain params.
    expect_raises(Exception, "boom") do
      FreeBSD::Jail.with({"name" => name, "path" => "/"}) { raise "boom" }
    end
    FreeBSD::Jail.find(name).should be_nil
  end
end
