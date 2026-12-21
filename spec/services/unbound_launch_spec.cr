require "./launch_a_support"
require "../unbound/spec_helper"
require "../../src/freebsd/privsep"
require "../../src/freebsd/services/unbound"

private alias LaunchSU = FreeBSD::Services::Unbound

# A minimal stand-in for unbound's control commands.
private class LaunchUnboundState
  getter zones = {} of String => String
  getter data = [] of String
  getter reloads = 0

  def handler : Proc(String, Array(String), String)
    ->(line : String, _data : Array(String)) { answer(line) }
  end

  private def answer(line : String) : String
    command, _, rest = line.split(' ', 2).last.partition(' ')
    case command
    when "status"
      "version: 1.2.3\nunbound (pid 77) is running...\n"
    when "local_data"
      @data << rest unless @data.includes?(rest)
      "ok\n"
    when "local_zone"
      name, _, type = rest.partition(' ')
      @zones[name] = type
      "ok\n"
    when "list_local_data"
      @data.map { |entry| "#{entry}\n" }.join
    when "list_local_zones"
      @zones.map { |name, type| "#{name} #{type}\n" }.join
    when "reload"
      @reloads += 1
      "ok\n"
    else
      "ok\n"
    end
  end
end

# Launches the unbound service for real: as a sandboxed `Sandbox.define`
# process (a built fixture; the fake unbound lives in this process) and
# through `Privsep::Daemon` on a Unix socket.
describe "FreeBSD::Services::Unbound launch" do
  it_on_capsicum "runs as a Capsicum process holding the control and conf.d directories" do
    state = LaunchUnboundState.new
    with_fake_unbound(state.handler) do |fake|
      LaunchA.socket_dir do |conf|
        # The fake socket is `<dir>/ctl`.
        result = LaunchA.fixture("unbound_launch.cr", {"CTL_DIR" => File.dirname(fake.path), "CONF_DIR" => conf})
        result.status.exit_code.should eq(0), "fixture failed: #{result.status.inspect}\n#{result.stderr}\n#{result.stdout}"
        out = result.stdout
        out.should contain("status: capmode=true path_open=false")
        out.should contain("list: web.lab.example.")
        out.should contain("persist: true false")
        out.should contain("denied: local_data web.other.example.")
        out.should contain("unpersist: true")
        state.zones.should eq({"lab.example." => "static"})
        state.reloads.should eq(1)
        Dir.children(conf).should be_empty
        result.stderr.should_not contain("sandbox[unbound]")
      end
    end
  end

  it_on_capsicum "serves clients of a Privsep::Daemon on a Unix socket" do
    state = LaunchUnboundState.new
    with_fake_unbound(state.handler) do |fake|
      LaunchA.socket_dir do |dir|
        path = File.join(dir, "unbound.sock")
        factory = -> {
          LaunchSU::Server.new(FreeBSD::Unbound::Control.new(fake.path), zones: ["lab.example"],
            record_types: ["A"], status: true)
        }
        daemon = FreeBSD::Privsep::Daemon.new(LaunchSU::Api, factory, socket: path,
          allow_uids: [LibC.getuid.to_i], log: IO::Memory.new).start
        begin
          client = LaunchSU::Api::Client.connect(path, server_uid: LibC.getuid)
          client.status.running?.should be_true
          client.local_data(LaunchSU::RecordData.new("web.lab.example", 60_u32, "A", "10.0.0.7"))
          client.list_local_data.map(&.rdata).should eq(["10.0.0.7"])
          # Denials are benign: they do not spend the error budget.
          200.times do
            expect_raises(LaunchSU::Api::Denied) { client.reload }
          end
          client.list_local_data.size.should eq(1)
          client.close
        ensure
          daemon.stop
        end
      end
    end
  end
end
