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

  property unsigned = [] of String
  property url_package = "curl"
  property url_digest = "ab" * 32

  def unsigned_repositories : Array(String)
    @unsigned
  end

  def explicit : Array(String)
    @calls << "explicit"
    @have.to_a.sort
  end

  def remove(names : Array(String), &_on_progress : SPkg::Progress ->) : Array(String)
    @calls << "remove #{names.join(',')}"
    gone = names.select { |name| @have.includes?(name) }
    gone.each { |name| @have.delete(name) }
    gone
  end

  def autoremove(&_on_progress : SPkg::Progress ->) : Array(String)
    @calls << "autoremove"
    [] of String
  end

  def install_url(url : String, sha256 : String, max_bytes : Int64, allowed : String -> Bool,
                  &_on_progress : SPkg::Progress ->) : String
    @calls << "install_url #{url} max=#{max_bytes}"
    raise SPkgApi::ChecksumMismatch.new unless sha256 == @url_digest
    raise SPkgApi::Denied.new(reason: "name") unless allowed.call(@url_package)
    @have << @url_package
    @url_package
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
      client.ensure_installed(["curl", "git"]).should eq(["curl", "git"])
      client.ensure_installed(["curl"]).should be_empty
      client.installed(["curl", "git"]).should eq(["curl", "git"])
      traps.none?.should be_true
    end
  end

  it_on_capsicum "answers installed? only for allowed names" do
    with_trap_capture do |_traps|
      backend = FakeBackend.new
      client = pkg_client(open_policy, backend)
      client.ensure_installed(["curl"])
      client.installed(["curl", "git"]).should eq(["curl"])
      expect_raises(SPkgApi::Denied) { client.installed(["vim"]) }.reason.should eq("name")
      backend.calls.none?(&.includes?("vim")).should be_true
    end
  end

  it_on_capsicum "denies everything without a configuration, and calls nothing" do
    with_trap_capture do |_traps|
      backend = FakeBackend.new
      client = pkg_client(SPkg::Policy.new, backend)
      expect_raises(SPkgApi::Denied) { client.ensure_installed(["curl"]) }.reason.should eq("unconfigured")
      expect_raises(SPkgApi::Denied) { client.installed(["curl"]) }.reason.should eq("unconfigured")
      expect_raises(SPkgApi::Denied) { client.update_catalog }.reason.should eq("unconfigured")
      backend.calls.should be_empty
    end
  end

  it_on_capsicum "denies names off the list and bad names, installing nothing" do
    with_trap_capture do |_traps|
      backend = FakeBackend.new
      client = pkg_client(open_policy, backend)
      expect_raises(SPkgApi::Denied) { client.ensure_installed(["curl", "rootkit"]) }.reason.should eq("name")
      expect_raises(SPkgApi::Invalid) { client.ensure_installed(["-y"]) }.reason.should eq("name")
      expect_raises(SPkgApi::Invalid) { client.ensure_installed(["curl;reboot"]) }
      expect_raises(SPkgApi::Invalid) { client.ensure_installed([] of String) }
      expect_raises(SPkgApi::LimitExceeded) { client.ensure_installed(["curl", "git", "py311", "py312"]) }.limit.should eq("packages")
      backend.calls.should be_empty
      backend.have.should eq(Set{"pkg"})
    end
  end

  it_on_capsicum "matches globs on the allow-list" do
    with_trap_capture do |_traps|
      backend = FakeBackend.new
      client = pkg_client(open_policy, backend)
      client.ensure_installed(["py311-requests"]).should eq(["py311-requests"])
    end
  end

  it_on_capsicum "refuses to work while an enabled repository is not allowed" do
    with_trap_capture do |_traps|
      backend = FakeBackend.new
      backend.repos = ["FreeBSD", "attacker"]
      client = pkg_client(open_policy, backend)
      expect_raises(SPkgApi::Denied) { client.ensure_installed(["curl"]) }.reason.should eq("repository")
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
      client.installed(["curl"])
      expect_raises(SPkgApi::Denied) { client.ensure_installed(["curl"]) }.reason.should eq("operation")
      expect_raises(SPkgApi::Denied) { client.update_catalog }.reason.should eq("operation")
    end
  end

  it_on_capsicum "lists, removes and autoremoves only what the policy allows" do
    with_trap_capture do |_traps|
      backend = FakeBackend.new
      client = pkg_client(open_policy, backend)
      client.ensure_installed(["curl"])
      client.explicit.should eq(["curl", "pkg"])
      client.remove(["curl"]).should eq(["curl"])
      client.remove(["curl"]).should be_empty
      expect_raises(SPkgApi::Denied) { client.remove(["pkg"]) }.reason.should eq("name")
      expect_raises(SPkgApi::Invalid) { client.remove(["-f"]) }
      client.autoremove.should be_empty
      backend.have.should eq(Set{"pkg"})
      backend.calls.none?(&.includes?("remove pkg")).should be_true
    end
  end

  it_on_capsicum "refuses a repository without a signature unless it is listed" do
    with_trap_capture do |_traps|
      backend = FakeBackend.new
      backend.unsigned = ["FreeBSD"]
      client = pkg_client(open_policy, backend)
      expect_raises(SPkgApi::Denied) { client.ensure_installed(["curl"]) }.reason.should eq("signature")
      expect_raises(SPkgApi::Denied) { client.update_catalog }.reason.should eq("signature")
      backend.calls.should be_empty
      allowed = SPkg::Policy.new(names: ["curl"], repositories: ["FreeBSD"], max_packages: 1,
        operations: SPkg::Policy::ALL_OPERATIONS, unsigned_repositories: ["FreeBSD"])
      pkg_client(allowed, backend).ensure_installed(["curl"]).should eq(["curl"])
    end
  end

  it_on_capsicum "installs a URL below a prefix with a matching digest" do
    with_trap_capture do |_traps|
      backend = FakeBackend.new
      policy = SPkg::Policy.new(names: ["curl"], repositories: ["FreeBSD"], max_packages: 1,
        operations: SPkg::Policy::ALL_OPERATIONS, url_prefixes: ["https://pkg.example.org/repo/"], max_url_bytes: 1024)
      client = pkg_client(policy, backend)
      url = "https://pkg.example.org/repo/curl-8.pkg"
      client.install_url(url, "AB" * 32).should eq("curl")
      backend.calls.last.should eq("install_url #{url} max=1024")
      expect_raises(SPkgApi::ChecksumMismatch) { client.install_url(url, "cd" * 32) }
      expect_raises(SPkgApi::Denied) { client.install_url("https://evil.example/curl.pkg", "ab" * 32) }.reason.should eq("url")
      expect_raises(SPkgApi::Denied) { client.install_url(url, "nothex") }.reason.should eq("sha256")
      backend.url_package = "rootkit"
      expect_raises(SPkgApi::Denied) { client.install_url(url, "ab" * 32) }.reason.should eq("name")
      backend.have.includes?("rootkit").should be_false
      backend.calls.count(&.starts_with?("install_url")).should eq(3)
    end
  end

  it_on_capsicum "sends progress events" do
    with_trap_capture do |_traps|
      backend = FakeBackend.new
      client = pkg_client(open_policy, backend)
      events = Channel(Tuple(String, String, Int64, Int64)).new(16)
      client.on_progress { |kind, package, current, total| events.send({kind, package, current, total}) }
      client.ensure_installed(["curl"])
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
      expect_raises(SPkgApi::Denied) { client.ensure_installed(["curl"]) }.reason.should eq("target")
      expect_raises(SPkgApi::Denied) { client.installed(["curl"]) }.reason.should eq("target")
      backend.calls.should be_empty
    end
  end
end
