# Fixture for spec/privsep/restart_spec.cr: a restartable process (`web`) that
# calls a process that is not restartable (`store`). The store keeps running
# while web dies and is started again; web gets a fresh edge to it each time.
require "../../../src/freebsd/sandbox"

FreeBSD::Privsep.service FixtureStore do
  rpc visit(process : String), returns: Int32
end

class FixtureStoreHandler < FixtureStore::Handler
  @visits = 0

  def visit(process : String) : Int32
    @visits += 1
  end
end

FreeBSD::Privsep.service FixtureControl do
  rpc report(line : String), returns: Int32
end

class FixtureControlHandler < FixtureControl::Handler
  getter lines = Channel(String).new(8)

  def report(line : String) : Int32
    @lines.send(line)
    0
  end
end

HANDLER = FixtureControlHandler.new

FreeBSD::Sandbox.define do
  serves FixtureControl, with: -> { HANDLER }

  process :store do
    serves FixtureStore, with: -> { FixtureStoreHandler.new }
  end

  process :web, restart: :on_failure, backoff: 500.milliseconds..2.seconds do
    talks_to :main, :store
    run do
      visit = FreeBSD::Sandbox.store.visit(FreeBSD::Privsep.process_name)
      FreeBSD::Sandbox.main.report("visit=#{visit} capmode=#{FreeBSD::Capsicum.sandboxed?}")
      LibC._exit(3) if visit == 1 # first start: die, store must survive
      sleep
    end
  end
end

exits = Channel(FreeBSD::Privsep::Graph::ChildExit).new(8)
FreeBSD::Privsep::Graph.on_exit { |event| exits.send(event) }

puts HANDLER.lines.receive
event = exits.receive
puts "exit code=#{event.status.try(&.exit_code)} restart=#{!event.restart_in.nil?}"
puts HANDLER.lines.receive
puts "done"
STDOUT.flush
LibC._exit(0)
