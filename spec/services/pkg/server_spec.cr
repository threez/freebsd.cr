require "../../spec_helper"
require "../../privsep/spec_helper"
require "../../../src/freebsd/services/pkg"

private alias SPkg = FreeBSD::Services::Pkg
private alias SPkgApi = FreeBSD::Services::Pkg::Api

# A package system that is a Set of names; records what it was asked.
private class FakeBackend < SPkg::Backend
  getter calls = [] of String
  property repos = ["FreeBSD"]
  getter have = Set{"pkg"}

  def enabled_repositories : Array(String)
    @repos
  end

  def installed(names : Array(String)) : Array(String)
    @calls << "installed #{names.join(',')}"
    names.select { |name| @have.includes?(name) }
  end

  def ensure(names : Array(String), update : Bool, &on_progress : SPkg::Progress ->) : Array(String)
    @calls << "ensure #{names.join(',')} update=#{update}"
    missing = names.reject { |name| @have.includes?(name) }
    missing.each do |name|
      on_progress.call(SPkg::Progress.new("install_begin", name, 0_i64, 0_i64))
      @have << name
      on_progress.call(SPkg::Progress.new("install_finished", name, 0_i64, 0_i64))
    end
    missing
  end

  def update_catalog(&on_progress : SPkg::Progress ->) : Nil
    @calls << "update_catalog"
    on_progress.call(SPkg::Progress.new("update_add", "", 1_i64, 2_i64))
  end
end

private def pkg_client(policy : SPkg::Policy, backend : SPkg::Backend, server : SPkg::Server? = nil) : SPkgApi::Client
  limits = FreeBSD::Privsep::Limits.new(error_budget: 1000, error_rate: 1000)
  server ||= SPkg::Server.new(policy, backend)
  a, b = seqpacket_pair
  FreeBSD::Privsep::Edge.new(b, peer: "main", local: "pkg", limits: limits, dispatcher: server).start
  SPkgApi::Client.new(FreeBSD::Privsep::Edge.new(a, peer: "pkg", local: "main", limits: limits).start)
end

private def open_policy : SPkg::Policy
  SPkg::Policy.new(names: ["curl", "git", "py3*"], repositories: ["FreeBSD"], max_packages: 3,
    operations: SPkg::Policy::ALL_OPERATIONS)
end

describe FreeBSD::Services::Pkg::Server do
  it_on_capsicum "installs what is missing and reports it" do
    with_trap_capture do |traps|
      backend = FakeBackend.new
      client = pkg_client(open_policy, backend)
      SPkg.unpack(client.ensure_installed("curl\ngit\n")).should eq(["curl", "git"])
      SPkg.unpack(client.ensure_installed("curl\n")).should be_empty
      SPkg.unpack(client.installed("curl\ngit\n")).should eq(["curl", "git"])
      traps.none?.should be_true
    end
  end

  it_on_capsicum "answers installed? only for allowed names" do
    with_trap_capture do |_traps|
      backend = FakeBackend.new
      client = pkg_client(open_policy, backend)
      client.ensure_installed("curl")
      SPkg.unpack(client.installed("curl\ngit\n")).should eq(["curl"])
      expect_raises(SPkgApi::Denied) { client.installed("vim") }.reason.should eq("name")
      backend.calls.none?(&.includes?("vim")).should be_true
    end
  end

  it_on_capsicum "denies everything without a configuration, and calls nothing" do
    with_trap_capture do |_traps|
      backend = FakeBackend.new
      client = pkg_client(SPkg::Policy.new, backend)
      expect_raises(SPkgApi::Denied) { client.ensure_installed("curl") }.reason.should eq("unconfigured")
      expect_raises(SPkgApi::Denied) { client.installed("curl") }.reason.should eq("unconfigured")
      expect_raises(SPkgApi::Denied) { client.update_catalog }.reason.should eq("unconfigured")
      backend.calls.should be_empty
    end
  end

  it_on_capsicum "denies names off the list and bad names, installing nothing" do
    with_trap_capture do |_traps|
      backend = FakeBackend.new
      client = pkg_client(open_policy, backend)
      expect_raises(SPkgApi::Denied) { client.ensure_installed("curl\nrootkit\n") }.reason.should eq("name")
      expect_raises(SPkgApi::Invalid) { client.ensure_installed("-y\n") }.reason.should eq("name")
      expect_raises(SPkgApi::Invalid) { client.ensure_installed("curl;reboot\n") }
      expect_raises(SPkgApi::Invalid) { client.ensure_installed("") }
      expect_raises(SPkgApi::LimitExceeded) { client.ensure_installed("curl\ngit\npy311\npy312\n") }.limit.should eq("packages")
      backend.calls.should be_empty
      backend.have.should eq(Set{"pkg"})
    end
  end

  it_on_capsicum "matches globs on the allow-list" do
    with_trap_capture do |_traps|
      backend = FakeBackend.new
      client = pkg_client(open_policy, backend)
      SPkg.unpack(client.ensure_installed("py311-requests\n")).should eq(["py311-requests"])
    end
  end

  it_on_capsicum "refuses to work while an enabled repository is not allowed" do
    with_trap_capture do |_traps|
      backend = FakeBackend.new
      backend.repos = ["FreeBSD", "attacker"]
      client = pkg_client(open_policy, backend)
      expect_raises(SPkgApi::Denied) { client.ensure_installed("curl") }.reason.should eq("repository")
      expect_raises(SPkgApi::Denied) { client.update_catalog }.reason.should eq("repository")
      backend.calls.should be_empty
    end
  end

  it_on_capsicum "only runs the enabled operations" do
    with_trap_capture do |_traps|
      backend = FakeBackend.new
      policy = SPkg::Policy.new(names: ["curl"], repositories: ["FreeBSD"], max_packages: 1,
        operations: [SPkg::Policy::Op::Installed])
      client = pkg_client(policy, backend)
      client.installed("curl")
      expect_raises(SPkgApi::Denied) { client.ensure_installed("curl") }.reason.should eq("operation")
      expect_raises(SPkgApi::Denied) { client.update_catalog }.reason.should eq("operation")
    end
  end

  it_on_capsicum "sends progress events" do
    with_trap_capture do |_traps|
      backend = FakeBackend.new
      client = pkg_client(open_policy, backend)
      events = Channel(Tuple(String, String, Int64, Int64)).new(16)
      client.on_progress { |kind, package, current, total| events.send({kind, package, current, total}) }
      client.ensure_installed("curl")
      events.receive.should eq({"install_begin", "curl", 0_i64, 0_i64})
      events.receive.should eq({"install_finished", "curl", 0_i64, 0_i64})
      client.update_catalog
      events.receive.should eq({"update_add", "", 1_i64, 2_i64})
    end
  end

  it_on_capsicum "refuses everything until the target is entered" do
    with_trap_capture do |_traps|
      backend = FakeBackend.new
      policy = SPkg::Policy.new(names: ["curl"], repositories: ["FreeBSD"], max_packages: 1,
        operations: SPkg::Policy::ALL_OPERATIONS, target: SPkg::Target.new(jail: "web"))
      server = SPkg::Server.new(policy, backend)
      server.target_entered?.should be_false
      client = pkg_client(policy, backend, server)
      expect_raises(SPkgApi::Denied) { client.ensure_installed("curl") }.reason.should eq("target")
      expect_raises(SPkgApi::Denied) { client.installed("curl") }.reason.should eq("target")
      backend.calls.should be_empty
    end
  end
end
