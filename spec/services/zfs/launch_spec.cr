require "../../spec_helper"
require "file_utils"
require "../../../src/freebsd/services/zfs"
require "../../../src/freebsd/privsep"

# Starts the ZFS service for real: as `Sandbox.define` processes (a fixture
# binary: the graph forks before the runtime) and through `Privsep::Daemon`
# on a temp Unix socket. The policies used refuse before libzfs is touched, so
# none of this needs root or a pool; the pool itself is covered by
# `server_root_spec.cr` (root only).
private ZFS_LAUNCH_BIN = File.tempname("zfs_launch", "")

describe "FreeBSD::Services::Zfs launch" do
  it_on_capsicum "runs as `sandbox false` graph processes, each with its own policy" do
    unless File.exists?(ZFS_LAUNCH_BIN)
      fixture = File.join(__DIR__, "..", "fixtures", "zfs_launch.cr")
      build = Process.run(CRYSTAL_BIN, ["build", fixture, "-o", ZFS_LAUNCH_BIN] + CRYSTAL_BUILD_FLAGS,
        output: Process::Redirect::Inherit, error: Process::Redirect::Inherit)
      raise "fixture build failed" unless build.success?
    end
    stdout = IO::Memory.new
    stderr = IO::Memory.new
    status = Process.run(ZFS_LAUNCH_BIN, output: stdout, error: stderr)
    status.exit_code.should eq(0), "#{status}\n#{stderr}"
    out = stdout.to_s
    out.should contain("destroy: denied operation")
    out.should contain("outside: denied prefix")
    out.should contain("escape: invalid name")
    out.should contain("list: denied operation")
    out.should contain("closed list: denied unconfigured")
    out.should contain("closed snapshot: denied unconfigured")
    stderr.to_s.should contain("sandbox[zfs]: PRIVILEGED PROCESS: capability mode is OFF")
    stderr.to_s.should contain("sandbox[closed]: PRIVILEGED PROCESS: capability mode is OFF")
  end

  it_on_capsicum "runs as a Privsep::Daemon on a Unix socket, for the allowed uid only" do
    dir = File.join(Dir.tempdir, "zfs-launch-#{Random::Secure.hex(6)}")
    Dir.mkdir(dir, 0o700)
    path = File.join(dir, "zfs.sock")
    uid = LibC.getuid
    policy = FreeBSD::Services::Zfs::Policy.new(prefix: "tank/vm", max_volume_size: "1G", max_datasets: 2,
      operations: [FreeBSD::Services::Zfs::Policy::Op::Snapshot])
    server = FreeBSD::Services::Zfs::Server.new(policy) # one shared server: its mutex serialises the clients
    begin
      daemon = FreeBSD::Privsep::Daemon.new(FreeBSD::Services::Zfs::Api, -> { server },
        socket: path, allow_uids: [uid.to_i], log: IO::Memory.new).start
      client = FreeBSD::Services::Zfs::Api::Client.connect(path, server_uid: uid)
      expect_raises(FreeBSD::Services::Zfs::Api::Denied) { client.destroy("tank/vm/a") }.reason.should eq("operation")
      expect_raises(FreeBSD::Services::Zfs::Api::Denied) { client.snapshot("tank/other/a", "s") }.reason.should eq("prefix")
      # a refusal is benign: many of them do not cut the client off
      40.times { expect_raises(FreeBSD::Services::Zfs::Api::Denied) { client.destroy("tank/vm/a") } }
      client.close
      daemon.stop

      refused = FreeBSD::Privsep::Daemon.new(FreeBSD::Services::Zfs::Api, -> { server },
        socket: path, allow_uids: [uid.to_i + 1], log: IO::Memory.new).start
      begin
        other = FreeBSD::Services::Zfs::Api::Client.connect(path)
        expect_raises(FreeBSD::Privsep::PeerGoneError | FreeBSD::Privsep::TimeoutError) { other.list("") }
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
  File.delete(ZFS_LAUNCH_BIN) if File.exists?(ZFS_LAUNCH_BIN)
end
