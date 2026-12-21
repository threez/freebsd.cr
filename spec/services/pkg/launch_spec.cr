require "../../spec_helper"
require "file_utils"
require "../../../src/freebsd/services/pkg"
require "../../../src/freebsd/privsep"

# Starts the package service for real: as a `Sandbox.define` process (a fixture
# binary: the graph forks before the runtime) and through `Privsep::Daemon` on
# a temp Unix socket. Both use a fake backend, so no root and no pkg database
# are needed; libpkg itself is covered by `libpkg_spec.cr`.
private PKG_LAUNCH_BIN = File.tempname("pkg_launch", "")

private class PkgLaunchSpecBackend < FreeBSD::Services::Pkg::Backend
  def enabled_repositories : Array(String)
    ["FreeBSD"]
  end

  def installed(names : Array(String)) : Array(String)
    names
  end

  def ensure(names : Array(String), update : Bool, &_on_progress : FreeBSD::Services::Pkg::Progress ->) : Array(String)
    names
  end

  def update_catalog(&_on_progress : FreeBSD::Services::Pkg::Progress ->) : Nil
  end
end

describe "FreeBSD::Services::Pkg launch" do
  it_on_capsicum "runs as a `sandbox false` graph process serving a Server built by a factory" do
    unless File.exists?(PKG_LAUNCH_BIN)
      fixture = File.join(__DIR__, "..", "fixtures", "pkg_launch.cr")
      build = Process.run(CRYSTAL_BIN, ["build", fixture, "-o", PKG_LAUNCH_BIN] + CRYSTAL_BUILD_FLAGS,
        output: Process::Redirect::Inherit, error: Process::Redirect::Inherit)
      raise "fixture build failed" unless build.success?
    end
    stdout = IO::Memory.new
    stderr = IO::Memory.new
    status = Process.run(PKG_LAUNCH_BIN, output: stdout, error: stderr)
    status.exit_code.should eq(0), "#{status}\n#{stderr}"
    out = stdout.to_s
    out.should contain("ensure: curl,git\n")
    out.should contain("again: 0")
    out.should contain("installed: curl,git")
    out.should contain("name: denied name")
    out.should contain("catalog: denied operation")
    out.should contain("limit: packages")
    out.should contain("progress: install_begin:curl,install_begin:git")
    stderr.to_s.should contain("sandbox[pkg]: PRIVILEGED PROCESS: capability mode is OFF")
  end

  it_on_capsicum "runs as a Privsep::Daemon on a Unix socket, for the allowed uid only" do
    dir = File.join(Dir.tempdir, "pkg-launch-#{Random::Secure.hex(6)}")
    Dir.mkdir(dir, 0o700)
    path = File.join(dir, "pkg.sock")
    uid = LibC.getuid
    policy = FreeBSD::Services::Pkg::Policy.new(names: ["curl"], repositories: ["FreeBSD"], max_packages: 1,
      operations: [FreeBSD::Services::Pkg::Policy::Op::Ensure])
    server = FreeBSD::Services::Pkg::Server.new(policy, PkgLaunchSpecBackend.new) # one shared server: libpkg is process-wide state
    begin
      daemon = FreeBSD::Privsep::Daemon.new(FreeBSD::Services::Pkg::Api, -> { server },
        socket: path, allow_uids: [uid.to_i], log: IO::Memory.new).start
      client = FreeBSD::Services::Pkg::Api::Client.connect(path, server_uid: uid)
      client.ensure_installed(["curl"]).should eq(["curl"])
      expect_raises(FreeBSD::Services::Pkg::Api::Denied) { client.ensure_installed(["wget"]) }.reason.should eq("name")
      expect_raises(FreeBSD::Services::Pkg::Api::Denied) { client.installed(["curl"]) }.reason.should eq("operation")
      40.times { expect_raises(FreeBSD::Services::Pkg::Api::Denied) { client.ensure_installed(["wget"]) } } # benign
      client.close
      daemon.stop

      refused = FreeBSD::Privsep::Daemon.new(FreeBSD::Services::Pkg::Api, -> { server },
        socket: path, allow_uids: [uid.to_i + 1], log: IO::Memory.new).start
      begin
        other = FreeBSD::Services::Pkg::Api::Client.connect(path)
        expect_raises(FreeBSD::Privsep::PeerGoneError | FreeBSD::Privsep::TimeoutError) { other.ensure_installed(["curl"]) }
        refused.refused.should eq(1)
      ensure
        refused.stop
      end
    ensure
      FileUtils.rm_rf(dir)
    end
  end
end

Spec.after_suite do
  File.delete(PKG_LAUNCH_BIN) if File.exists?(PKG_LAUNCH_BIN)
end
