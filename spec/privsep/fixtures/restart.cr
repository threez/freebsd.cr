# Fixture for spec/privsep/restart_spec.cr: a restartable graph process that
# runs plain code (a stand-in for a web front end), talks to main, and is
# started again, through the privileged spawner, after it died. Main itself
# is sandboxed.
#
# Modes (ARGV[0]): "crash" (web exits 3 on its first start, runs on the second),
# "trap" (web violates the protocol on its first start), "clean" (web exits 0,
# not restarted), "plain" (web runs, nothing fails), "abuse" (main, as if
# compromised, asks the spawner for restarts it must refuse).
require "../../../src/freebsd/sandbox"

FreeBSD::Privsep.service FixtureControl do
  rpc hello(pid : Int64, capmode : Bool, process : String), returns: Int32
end

class FixtureControlHandler < FixtureControl::Handler
  getter attempts = 0
  getter seen = Channel(String).new(8)

  def hello(pid : Int64, capmode : Bool, process : String) : Int32
    @attempts += 1
    @seen.send("attempt=#{@attempts} process=#{process} capmode=#{capmode} pid_differs=#{pid != Process.pid}")
    @attempts
  end
end

MODE    = ARGV[0]? || "plain"
HANDLER = FixtureControlHandler.new

FreeBSD::Sandbox.define do
  serves FixtureControl, with: -> { HANDLER }

  process :web, restart: :on_failure, backoff: 800.milliseconds..2.seconds do
    talks_to :main
    run do
      attempt = FreeBSD::Sandbox.main.hello(Process.pid.to_i64, FreeBSD::Capsicum.sandboxed?, FreeBSD::Privsep.process_name)
      case {MODE, attempt}
      when {"crash", 1}
        LibC._exit(3)
      when {"trap", 1}
        FreeBSD::Sandbox.main.edge.call("nope", Bytes.empty)
      when {"abuse", 1}
        LibC._exit(3)
      when {"abuse", 2}
        sleep 200.milliseconds
        LibC._exit(4)
      when {"clean", _}
        LibC._exit(0)
      end
      sleep
    end
  end
end

exits = Channel(FreeBSD::Privsep::Graph::ChildExit).new(8)
FreeBSD::Privsep::Graph.on_exit { |event| exits.send(event) }

case MODE
when "plain"
  puts HANDLER.seen.receive
  puts "main capmode=#{FreeBSD::Capsicum.sandboxed?}"
when "crash", "trap"
  puts HANDLER.seen.receive
  event = exits.receive
  puts "exit trapped=#{event.trapped} restart=#{!event.restart_in.nil?} code=#{event.status.try(&.exit_code)}"
  puts HANDLER.seen.receive
when "stay"
  # Stay up so that the spec can kill the web process from outside.
  puts HANDLER.seen.receive
  puts "ready"
  STDOUT.flush
  loop { puts HANDLER.seen.receive; STDOUT.flush }
when "abuse"
  puts HANDLER.seen.receive
  exits.receive
  puts HANDLER.seen.receive # started again by the spawner, running now
  ask = ->(label : String) do
    FreeBSD::Privsep::Graph::Spawner.request(0)
    puts "abuse #{label}: accepted"
  rescue ex : FreeBSD::Privsep::Graph::SpawnRefusedError
    puts "abuse #{label}: #{ex.message}"
  end
  ask.call("running")
  exits.receive # it ended; the backoff has not passed
  ask.call("too-soon")
when "clean"
  puts HANDLER.seen.receive
  event = exits.receive
  puts "exit trapped=#{event.trapped} restart=#{!event.restart_in.nil?} code=#{event.status.try(&.exit_code)}"
  sleep 500.milliseconds
  puts "attempts=#{HANDLER.attempts}"
end
puts "done"
STDOUT.flush
LibC._exit(0)
