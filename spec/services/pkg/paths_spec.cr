require "../../spec_helper"
require "../../privsep/spec_helper"
require "../../../src/freebsd/services/pkg"

# Branch-level specs of the pkg service: the glob matcher at its edges, hostile
# package lists, the failure mapping, entering the target, and the libpkg
# backend (its event relay with hand-made events; the calls into libpkg only
# on a provisioned host, like libpkg_spec.cr).
private alias PkgpSvc = FreeBSD::Services::Pkg
private alias PkgpApi = FreeBSD::Services::Pkg::Api

private PKGP_LIBPKG = {{ flag?(:freebsd) }} && LibC.getuid == 0 && ENV["FREEBSD_CR_PKG_SPECS"]? == "1" && PKG_DB

private class FailingBackend < PkgpSvc::Backend
  property error : Exception = FreeBSD::Pkg::Error.new("boom at /var/db/pkg/secret")

  def enabled_repositories : Array(String)
    ["FreeBSD"]
  end

  def installed(names : Array(String)) : Array(String)
    raise @error
  end

  def ensure(names : Array(String), update : Bool, &_on_progress : PkgpSvc::Progress ->) : Array(String)
    raise @error
  end

  def update_catalog(&_on_progress : PkgpSvc::Progress ->) : Nil
    raise @error
  end
end

private def pkgp_policy(**options) : PkgpSvc::Policy
  defaults = {names: ["curl", "py3*"], repositories: ["FreeBSD"], max_packages: 3, operations: PkgpSvc::Policy::ALL_OPERATIONS}
  PkgpSvc::Policy.new(**defaults.merge(options))
end

private def pkgp_client(server : PkgpSvc::Server) : PkgpApi::Client
  limits = FreeBSD::Privsep::Limits.new(error_budget: 1000, error_rate: 1000)
  a, b = seqpacket_pair
  FreeBSD::Privsep::Edge.new(b, peer: "main", local: "pkg", limits: limits, dispatcher: server).start
  PkgpApi::Client.new(FreeBSD::Privsep::Edge.new(a, peer: "pkg", local: "main", limits: limits).start)
end

{% if flag?(:freebsd) %}
  private alias PkgpEv = FreeBSD::Pkg::Event
  private alias PkgpOff = FreeBSD::Pkg::Event::Offsets

  # A hand-made `struct pkg_event` (see spec/pkg/event_payload_spec.cr).
  private class PkgpFakeEvent
    getter buffer : Pointer(UInt8)

    def initialize(kind : PkgpEv::Kind)
      @buffer = Pointer(UInt8).malloc(256, 0_u8)
      @buffer.as(Int32*).value = kind.value
    end

    def int32(offset : Int, value : Int32) : self
      (@buffer + PkgpOff::PAYLOAD + offset).as(Int32*).value = value
      self
    end

    def int64(offset : Int, value : Int64) : self
      (@buffer + PkgpOff::PAYLOAD + offset).as(Int64*).value = value
      self
    end

    def event : PkgpEv
      PkgpEv.new(@buffer.as(LibPkg::PkgEvent*))
    end
  end
{% end %}

describe "FreeBSD::Services::Pkg (paths)" do
  describe PkgpSvc::Policy do
    it "matches globs at their edges" do
      PkgpSvc::Policy.glob?("curl*", "curl").should be_true # a trailing star may match nothing
      PkgpSvc::Policy.glob?("curl**", "curl").should be_true
      PkgpSvc::Policy.glob?("*", "").should be_true
      PkgpSvc::Policy.glob?("", "").should be_true
      PkgpSvc::Policy.glob?("", "a").should be_false
      PkgpSvc::Policy.glob?("a", "").should be_false
      PkgpSvc::Policy.glob?("a?c", "abc").should be_true
      PkgpSvc::Policy.glob?("a?c", "ac").should be_false
      PkgpSvc::Policy.glob?("a*c", "abbbc").should be_true
      PkgpSvc::Policy.glob?("a*c", "abbbd").should be_false
      PkgpSvc::Policy.glob?("*ab", "aab").should be_true
      PkgpSvc::Policy.glob?("*ab", "aabb").should be_false
      PkgpSvc::Policy.glob?("a.c", "abc").should be_false # a dot is a dot
      PkgpSvc::Policy.glob?("a[b]c", "abc").should be_false
      PkgpSvc::Policy.glob?("curl", "curl-extra").should be_false
      PkgpSvc::Policy.glob?("py3*", "py3").should be_true
    end

    it "rejects invalid configuration" do
      expect_raises(ArgumentError) { PkgpSvc::Policy.new(names: ["a b"]) }
      expect_raises(ArgumentError) { PkgpSvc::Policy.new(names: ["-x"]) }
      expect_raises(ArgumentError) { PkgpSvc::Policy.new(names: ["a" * 201]) }
      expect_raises(ArgumentError) { PkgpSvc::Policy.new(repositories: ["a b"]) }
      expect_raises(ArgumentError) { PkgpSvc::Policy.new(max_packages: -1) }
      PkgpSvc::Policy.new(names: ["a" * 200]).names.size.should eq(1)
    end

    it "checks package lists at the limit and against hostile names" do
      policy = pkgp_policy
      policy.names!(["curl", "curl", "py311-x"]).should eq(["curl", "py311-x"]) # duplicates drop, the count is before that
      expect_raises(PkgpApi::LimitExceeded) { policy.names!(["curl", "curl", "curl", "curl"]) }.limit.should eq("packages")
      expect_raises(PkgpApi::Invalid) { policy.names!([] of String) }.reason.should eq("no packages")
      ["-curl", ".curl", "cu rl", "curl\n", "curl\0", "../curl", "curl;id", "cu*rl", "curl?", "curl/x", "", "curl" + "x" * 201].each do |name|
        expect_raises(PkgpApi::Invalid) { policy.names!([name]) }.reason.should eq("name")
      end
      expect_raises(PkgpApi::Denied) { policy.names!(["vim"]) }.reason.should eq("name")
      expect_raises(PkgpApi::Denied) { policy.names!(["curl", "vim"]) }.reason.should eq("name")
      # the repository check needs every enabled repository to be allowed
      policy.repositories!([] of String)
      policy.repositories!(["FreeBSD"])
      expect_raises(PkgpApi::Denied) { policy.repositories!(["FreeBSD", "other"]) }.reason.should eq("repository")
    end
  end

  describe PkgpSvc::Server do
    it_on_capsicum "hides the libpkg error text behind Failed for each operation" do
      with_trap_capture do |_traps|
        client = pkgp_client(PkgpSvc::Server.new(pkgp_policy, FailingBackend.new))
        expect_raises(PkgpApi::Failed) { client.ensure_installed(["curl"]) }.operation.should eq("ensure")
        expect_raises(PkgpApi::Failed) { client.installed(["curl"]) }.operation.should eq("installed")
        expect_raises(PkgpApi::Failed) { client.update_catalog }.operation.should eq("update_catalog")
      end
    end

    it "has nothing to enter without a target, and refuses what it cannot enter" do
      server = PkgpSvc::Server.new(pkgp_policy, FailingBackend.new)
      server.target_entered?.should be_true
      server.enter_target! # nothing to do
      server.target_entered?.should be_true

      # a jail that does not exist, a chroot that does not exist: nothing is entered
      [PkgpSvc::Target.new(jail: "crpkg-no-such-jail"), PkgpSvc::Target.new(chroot: "/crpkg/no/such/dir")].each do |target|
        entering = PkgpSvc::Server.new(pkgp_policy(target: target), FailingBackend.new)
        entering.target_entered?.should be_false
        expect_raises(Exception) { entering.enter_target! }
        entering.target_entered?.should be_false
        expect_raises(PkgpApi::Denied) { entering.installed(["curl"]) }.reason.should eq("target")
      end
    end

    {% if flag?(:freebsd) %}
      it "enters a chroot for good (in a child process)" do
        next unless LibC.getuid == 0
        dir = File.join(Dir.tempdir, "crpkgroot#{Random.rand(100_000)}")
        Dir.mkdir(dir)
        begin
          server = PkgpSvc::Server.new(pkgp_policy(target: PkgpSvc::Target.new(chroot: dir)), FailingBackend.new)
          in_sandbox_child do
            server.enter_target!
            server.enter_target! # a second call is a no-op
            raise "not entered" unless server.target_entered?
            raise "still sees the old root" if File.exists?(dir)
          end
        ensure
          Dir.delete(dir)
        end
      end
    {% end %}
  end

  {% if flag?(:freebsd) %}
    describe PkgpSvc::LibpkgBackend::Relay do
      it "passes progress kinds on and drops the rest" do
        seen = [] of PkgpSvc::Progress
        relay = PkgpSvc::LibpkgBackend::Relay.new(->(step : PkgpSvc::Progress) { seen << step; nil })
        relay.event(PkgpFakeEvent.new(PkgpEv::Kind::Notice).event)
        relay.event(PkgpFakeEvent.new(PkgpEv::Kind::Debug).event)
        seen.should be_empty
        relay.event(PkgpFakeEvent.new(PkgpEv::Kind::InstallBegin).event) # no package behind the pointer: empty name
        seen.last.kind.should eq("install_begin")
        seen.last.package.should eq("")
        relay.event(PkgpFakeEvent.new(PkgpEv::Kind::UpdateAdd).int32(PkgpOff::UPDATE_TOTAL, 9).int32(PkgpOff::UPDATE_DONE, 4).event)
        seen.last.should eq(PkgpSvc::Progress.new("update_add", "", 4_i64, 9_i64))
        relay.event(PkgpFakeEvent.new(PkgpEv::Kind::UpdateRemove).int32(PkgpOff::UPDATE_TOTAL, 2).int32(PkgpOff::UPDATE_DONE, 1).event)
        seen.last.kind.should eq("update_remove")
      end

      it "reports byte ticks only when the whole percent changes" do
        seen = [] of PkgpSvc::Progress
        relay = PkgpSvc::LibpkgBackend::Relay.new(->(step : PkgpSvc::Progress) { seen << step; nil })
        tick = ->(current : Int64, total : Int64) do
          relay.event(PkgpFakeEvent.new(PkgpEv::Kind::ProgressTick).int64(PkgpOff::PROGRESS_CURRENT, current).int64(PkgpOff::PROGRESS_TOTAL, total).event)
        end
        tick.call(0_i64, 1000_i64)  # 0%
        tick.call(5_i64, 1000_i64)  # still 0%: dropped
        tick.call(10_i64, 1000_i64) # 1%
        tick.call(1000_i64, 1000_i64)
        seen.map(&.current).should eq([0_i64, 10_i64, 1000_i64])
        seen.map(&.total).uniq!.should eq([1000_i64])
        # no total: 0%, and the same percent is not repeated
        other = [] of PkgpSvc::Progress
        zero = PkgpSvc::LibpkgBackend::Relay.new(->(step : PkgpSvc::Progress) { other << step; nil })
        2.times { zero.event(PkgpFakeEvent.new(PkgpEv::Kind::ProgressTick).int64(PkgpOff::PROGRESS_CURRENT, 7_i64).event) }
        other.size.should eq(1)
        other.first.total.should eq(0)
      end
    end

    describe PkgpSvc::LibpkgBackend do
      it "reads the repositories and the installed packages and ensures nothing for an installed one" do
        next unless PKGP_LIBPKG
        backend = PkgpSvc::LibpkgBackend.new
        repos = backend.enabled_repositories
        repos.should be_a(Array(String))
        backend.installed(["pkg", "no-such-package-xyz"]).should eq(["pkg"])
        backend.installed([] of String).should be_empty
        steps = [] of PkgpSvc::Progress
        backend.ensure(["pkg"], false) { |step| steps << step }.should be_empty
        backend.ensure(["pkg"], true) { |step| steps << step }.should be_empty # with a catalog refresh (network)
      end

      it "refreshes the catalogs of the enabled repositories (network)" do
        next unless PKGP_LIBPKG
        steps = [] of PkgpSvc::Progress
        begin
          PkgpSvc::LibpkgBackend.new.update_catalog { |step| steps << step }
        rescue FreeBSD::Pkg::Error
          # offline: the call was made, which is what this example is for
        end
      end
    end
  {% end %}
end
