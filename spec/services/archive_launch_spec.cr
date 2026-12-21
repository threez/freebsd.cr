require "./launch_a_support"
require "../../src/freebsd/privsep"
require "../../src/freebsd/services/archive"

private alias LaunchSA = FreeBSD::Services::Archive

# Launches the archive service for real: as a `Sandbox.define` process (a
# built fixture) and through `Privsep::Daemon` on a Unix socket.
describe "FreeBSD::Services::Archive launch" do
  it_on_capsicum "runs as a sandboxed `Sandbox.define` process" do
    result = LaunchA.fixture("archive_launch.cr")
    result.status.exit_code.should eq(0), "fixture failed: #{result.status.inspect}\n#{result.stderr}\n#{result.stdout}"
    out = result.stdout
    out.should contain("entries: b.txt,dir,dir/a.txt")
    out.should contain(%(read: 6 "alpha\\n"))
    out.should contain("probe: capmode=true path_open=false")
    out.should contain("denied: zstd")
    out.should contain("garbage: BadArchive")
    result.stderr.should_not contain("sandbox[archive]")
  end

  it_on_capsicum "serves clients of a Privsep::Daemon on a Unix socket" do
    LaunchA.socket_dir do |dir|
      path = File.join(dir, "archive.sock")
      factory = -> { LaunchSA::Server.new(filters: ["xz"], max_entries: 100, max_entry_bytes: 1_u64 << 20, max_total_bytes: 8_u64 << 20) }
      daemon = FreeBSD::Privsep::Daemon.new(LaunchSA::Api, factory, socket: path,
        allow_uids: [LibC.getuid.to_i], log: IO::Memory.new).start
      begin
        io = IO::Memory.new
        FreeBSD::Archive::Writer.open(io, FreeBSD::Archive::Format::Tar, compression: FreeBSD::Archive::Compression::Xz) do |tar|
          tar.add_file("x.txt", "daemon\n")
        end
        file = LaunchA.scratch(io.to_slice)
        client = LaunchSA::Api::Client.connect(path, server_uid: LibC.getuid)
        client.list(file, 0_u32, 10_u32).entries.map(&.path).should eq(["x.txt"])
        dest = LaunchA.scratch
        file.rewind
        client.read_entry(file, "x.txt", dest, UInt64::MAX).should eq(7)
        dest.rewind
        dest.gets_to_end.should eq("daemon\n")
        # A denied command is a benign error: it does not spend the budget,
        # and the connection stays usable.
        file.rewind
        200.times do
          expect_raises(LaunchSA::Api::FilterDenied) { client.decompress(file, dest, "gzip", UInt64::MAX) }
        end
        client.list(file, 0_u32, 10_u32).entries.size.should eq(1)
        client.close
      ensure
        daemon.stop
      end
    end
  end
end
