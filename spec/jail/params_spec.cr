require "./spec_helper"

# Unprivileged specs: everything here works without root and inside a jail.
describe FreeBSD::Jail do
  describe ".param_value" do
    it "converts Crystal values to jail(8) syntax" do
      FreeBSD::Jail.param_value("web").should eq("web")
      FreeBSD::Jail.param_value(true).should eq("true")
      FreeBSD::Jail.param_value(false).should eq("false")
      FreeBSD::Jail.param_value(3).should eq("3")
      FreeBSD::Jail.param_value(FreeBSD::Jail::Sys::Inherit).should eq("inherit")
      FreeBSD::Jail.param_value(:new).should eq("new")
      FreeBSD::Jail.param_value(nil).should be_nil
    end

    it "joins lists with commas" do
      FreeBSD::Jail.param_value(["192.0.2.1", "192.0.2.2"]).should eq("192.0.2.1,192.0.2.2")
      FreeBSD::Jail.param_value([Socket::IPAddress.new("2001:db8::1", 0)]).should eq("2001:db8::1")
      FreeBSD::Jail.param_value([] of String).should eq("")
    end
  end

  describe ".normalize" do
    it "accepts hashes and named tuples" do
      FreeBSD::Jail.normalize({"name" => "a", "persist" => true}).should eq([{"name", "a"}, {"persist", "true"}])
      FreeBSD::Jail.normalize({"host.hostname": "h", securelevel: 2}).should eq([{"host.hostname", "h"}, {"securelevel", "2"}])
    end
  end

  it_on_capsicum "lists the kernel's parameters with types" do
    params = FreeBSD::Jail.params.to_h { |info| {info.name, info} }
    params["name"].type.should eq(FreeBSD::Jail::ParamInfo::Type::String)
    params["host.hostname"].type.should eq(FreeBSD::Jail::ParamInfo::Type::String)
    params["host.hostname"].size.should be > 0
    params["persist"].type.should eq(FreeBSD::Jail::ParamInfo::Type::Bool)
    params["securelevel"].type.should eq(FreeBSD::Jail::ParamInfo::Type::Int)
    params["host"].type.should eq(FreeBSD::Jail::ParamInfo::Type::JailSys)
  end

  it_on_capsicum "tells create-only and read-only parameters apart" do
    path = FreeBSD::Jail.describe("path")
    path.settable?.should be_true
    path.updatable?.should be_false

    hostname = FreeBSD::Jail.describe("host.hostname")
    hostname.settable?.should be_true
    hostname.updatable?.should be_true

    parent = FreeBSD::Jail.describe("parent")
    parent.settable?.should be_false
  end

  it_on_capsicum "describes negated bools and address lists" do
    FreeBSD::Jail.describe("nopersist").type.should eq(FreeBSD::Jail::ParamInfo::Type::Bool)
    FreeBSD::Jail.describe("allow.noraw_sockets").type.should eq(FreeBSD::Jail::ParamInfo::Type::Bool)

    ip4 = FreeBSD::Jail.describe("ip4.addr")
    ip4.type.should eq(FreeBSD::Jail::ParamInfo::Type::IPv4)
    ip4.array?.should be_true
  end

  it_on_capsicum "raises UnknownParamError for unknown names" do
    ex = expect_raises(FreeBSD::Jail::UnknownParamError, /bogus\.param/) do
      FreeBSD::Jail.describe("bogus.param")
    end
    ex.param.should eq("bogus.param")
  end

  it_on_capsicum "rejects unknown names and bad values before calling jail_set" do
    expect_raises(FreeBSD::Jail::UnknownParamError) do
      FreeBSD::Jail.create(name: test_jail_name("bogus"), path: "/", "bogus.param": "x")
    end
    expect_raises(FreeBSD::Jail::InvalidParamError, /non-integer value "abc"/) do
      FreeBSD::Jail.create(name: test_jail_name("bad"), path: "/", securelevel: "abc")
    end
    expect_raises(FreeBSD::Jail::InvalidParamError, /not an IPv4 address/) do
      FreeBSD::Jail.create(name: test_jail_name("bad"), path: "/", "ip4.addr": ["not-an-ip"])
    end
  end

  it_on_capsicum "returns nil / raises for jails that do not exist" do
    FreeBSD::Jail.find(test_jail_name("missing")).should be_nil
    FreeBSD::Jail.find(999_999).should be_nil
    expect_raises(FreeBSD::Jail::NotFoundError) { FreeBSD::Jail.find!(999_999) }
    # jail_remove checks privilege before the jid
    expect_raises(JAIL_ROOT ? FreeBSD::Jail::NotFoundError : FreeBSD::Jail::PermissionError) do
      FreeBSD::Jail.remove(999_999)
    end
  end

  it_on_capsicum "lists jails without root" do
    jails = FreeBSD::Jail.all
    jails.should be_a(Array(FreeBSD::Jail::Handle))
    jids = jails.map(&.jid)
    jids.should eq(jids.sort)
  end

  it_on_capsicum "refuses to create a jail without root" do
    next if JAIL_ROOT
    expect_raises(FreeBSD::Jail::PermissionError, /jail_set/) do
      FreeBSD::Jail.create(name: test_jail_name("noroot"), path: "/")
    end
  end
end
