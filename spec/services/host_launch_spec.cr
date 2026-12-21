require "../spec_helper"
require "file_utils"
require "../../src/freebsd/services/host"
require "../../src/freebsd/privsep"

# Starts the host service for real: as a `Sandbox.define` process (a fixture
# binary, because the graph forks before the runtime) and through
# `Privsep::Daemon` on a temp Unix socket.
private HOST_LAUNCH_BIN = File.tempname("host_launch", "")

describe "FreeBSD::Services::Host launch" do
  it_on_capsicum "runs as a `sandbox false` graph process with the groups of its args" do
    unless File.exists?(HOST_LAUNCH_BIN)
      fixture = File.join(__DIR__, "fixtures", "host_launch.cr")
      build = Process.run(CRYSTAL_BIN, ["build", fixture, "-o", HOST_LAUNCH_BIN] + CRYSTAL_BUILD_FLAGS,
        output: Process::Redirect::Inherit, error: Process::Redirect::Inherit)
      raise "fixture build failed" unless build.success?
    end
    stdout = IO::Memory.new
    stderr = IO::Memory.new
    status = Process.run(HOST_LAUNCH_BIN, output: stdout, error: stderr)
    status.exit_code.should eq(0), "#{status}\n#{stderr}"
    out = stdout.to_s
    out.should contain("graph load: true")
    out.should contain("graph uptime: true")
    out.should contain("graph memory: denied memory")
    out.should contain("graph process_usage: denied")
    stderr.to_s.should contain("sandbox[host]: PRIVILEGED PROCESS: capability mode is OFF")
  end

  it_on_capsicum "runs as a Privsep::Daemon on a Unix socket, for the allowed uid only" do
    dir = File.join(Dir.tempdir, "host-launch-#{Random::Secure.hex(6)}")
    Dir.mkdir(dir, 0o700)
    path = File.join(dir, "host.sock")
    uid = LibC.getuid
    begin
      daemon = FreeBSD::Privsep::Daemon.new(FreeBSD::Services::Host::Api,
        -> { FreeBSD::Services::Host::Server.new(groups: [FreeBSD::Services::Host::Group::Memory]) },
        socket: path, allow_uids: [uid.to_i], log: IO::Memory.new).start
      client = FreeBSD::Services::Host::Api::Client.connect(path, server_uid: uid)
      client.memory.total.should be > 0
      expect_raises(FreeBSD::Services::Host::Api::Denied) { client.load }
      client.close
      daemon.stop

      refused = FreeBSD::Privsep::Daemon.new(FreeBSD::Services::Host::Api,
        -> { FreeBSD::Services::Host::Server.new(groups: FreeBSD::Services::Host::Group.values) },
        socket: path, allow_uids: [uid.to_i + 1], log: IO::Memory.new).start
      begin
        other = FreeBSD::Services::Host::Api::Client.connect(path)
        expect_raises(FreeBSD::Privsep::PeerGoneError | FreeBSD::Privsep::TimeoutError) { other.uptime }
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
  File.delete(HOST_LAUNCH_BIN) if File.exists?(HOST_LAUNCH_BIN)
end
