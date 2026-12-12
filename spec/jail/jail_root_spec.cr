require "./spec_helper"

# Root-only lifecycle checks (they self-skip otherwise; CI runs the specs as
# root in a FreeBSD VM). Every jail is rooted at "/", has a unique name and
# is removed in an `ensure`.
describe FreeBSD::Jail do
  it "creates, finds and removes a persistent jail" do
    pending!("requires root") unless JAIL_ROOT
    name = test_jail_name("life")
    handle = FreeBSD::Jail.create(name: name, path: "/", "host.hostname": "life.test")
    begin
      handle.jid.should be > 0
      handle.name.should eq(name)
      handle.path.should eq("/")
      handle.hostname.should eq("life.test")
      handle.persist?.should be_true
      handle.dying?.should be_false
      handle.parent.should eq(0)
      handle.exists?.should be_true

      FreeBSD::Jail.find(name).should eq(handle)
      FreeBSD::Jail.find(handle.jid).should eq(handle)
      FreeBSD::Jail.all.should contain(handle)
    ensure
      handle.remove
    end
    FreeBSD::Jail.find(name).should be_nil
    expect_raises(FreeBSD::Jail::NotFoundError) { handle.remove }
  end

  it "reads several parameters and the whole jail" do
    pending!("requires root") unless JAIL_ROOT
    with_test_jail("read", {"host.hostname" => "read.test", "securelevel" => 2} of String => FreeBSD::Jail::Value) do |jail|
      values = jail.get("host.hostname", "securelevel", "persist")
      values["host.hostname"].should eq("read.test")
      values["securelevel"].should eq("2")
      values["persist"].should eq("true")

      all = jail.to_h
      all["name"].should eq(jail.name)
      all["jid"].should eq(jail.jid.to_s)
      all["path"].should eq("/")
      all.has_key?("lastjid").should be_false
    end
  end

  it "updates parameters of a running jail" do
    pending!("requires root") unless JAIL_ROOT
    with_test_jail("update", {"allow.raw_sockets" => false} of String => FreeBSD::Jail::Value) do |jail|
      jail["allow.raw_sockets"].should eq("false")
      jail.update("host.hostname": "updated.test", "allow.raw_sockets": true)
      jail.hostname.should eq("updated.test")
      jail["allow.raw_sockets"].should eq("true")
    end
  end

  it "reports kernel errors with the kernel's message" do
    pending!("requires root") unless JAIL_ROOT
    with_test_jail("errors") do |jail|
      # path is create-only
      expect_raises(FreeBSD::Jail::Error, /jail_set/) do
        jail.update(path: "/tmp")
      end
      # name already taken
      expect_raises(FreeBSD::Jail::ExistsError) do
        FreeBSD::Jail.create(name: jail.name, path: "/")
      end
    end
  end

  it "sets and reads address lists" do
    pending!("requires root") unless JAIL_ROOT
    with_test_jail("ip", {"ip4.addr" => ["192.0.2.10", "192.0.2.11"]} of String => FreeBSD::Jail::Value) do |jail|
      jail.ip4.should eq(["192.0.2.10", "192.0.2.11"])
      jail.update("ip4.addr": [Socket::IPAddress.new("192.0.2.12", 0)])
      jail.ip4.should eq(["192.0.2.12"])
    end
  end

  it "reads and updates jailsys parameters" do
    pending!("requires root") unless JAIL_ROOT
    with_test_jail("sys", {"sysvshm" => FreeBSD::Jail::Sys::New} of String => FreeBSD::Jail::Value) do |jail|
      jail["sysvshm"].should eq("new")
      jail.update(sysvshm: :disable)
      jail["sysvshm"].should eq("disable")
    end
  end

  it "refuses a non-persistent jail without processes" do
    pending!("requires root") unless JAIL_ROOT
    expect_raises(FreeBSD::Jail::InvalidParamError, /must persist or attach/) do
      FreeBSD::Jail.set({"name" => test_jail_name("nopersist"), "path" => "/", "persist" => false}, :create)
    end
  end
end
