require "./spec_helper"
require "file_utils"

FreeBSD::Privsep.service PerEdgeSvc do
  rpc whoami, returns: String
  rpc bump, returns: Int64
end

# Lifecycle callbacks of every PerEdgeSvcHandler land here.
private PER_EDGE_LOG = [] of String

# One handler per edge: counts its own calls, knows its edge.
class PerEdgeSvcHandler < PerEdgeSvc::Handler
  getter edge : FreeBSD::Privsep::Edge

  def initialize(@edge : FreeBSD::Privsep::Edge)
    @count = 0_i64
  end

  protected def on_edge_opened(edge : FreeBSD::Privsep::Edge) : Nil
    PER_EDGE_LOG << "opened #{edge.peer}"
  end

  protected def on_edge_closed(edge : FreeBSD::Privsep::Edge) : Nil
    PER_EDGE_LOG << "closed #{edge.peer}"
  end

  def whoami : String
    creds = @edge.credentials
    creds ? "uid=#{creds.uid} pid_set=#{creds.pid != 0}" : "nocreds"
  end

  def bump : Int64
    @count += 1
  end
end

private PER_EDGE_BIN = File.tempname("privsep_per_edge", "")

private def per_edge_eventually(within : Time::Span = 2.seconds, &)
  deadline = Time.instant + within
  until yield
    raise "condition not reached within #{within}" if Time.instant > deadline
    sleep 5.milliseconds
  end
end

private def per_edge_dir : String
  dir = File.join(Dir.tempdir, "privsep-peredge-#{Random::Secure.hex(6)}")
  Dir.mkdir(dir, 0o700)
  File.chmod(dir, 0o700)
  dir
end

describe "per-edge handlers" do
  it_on_capsicum "gives an edge its own handler and reports its close" do
    PER_EDGE_LOG.clear
    a, b = seqpacket_pair
    edge = FreeBSD::Privsep::Edge.new(b, peer: "app", local: "db")
    handler = PerEdgeSvcHandler.new(edge)
    edge.serve(handler).start
    client = PerEdgeSvc::Client.new(FreeBSD::Privsep::Edge.new(a, peer: "db", local: "app").start)
    client.bump.should eq(1)
    client.bump.should eq(2)
    client.whoami.should eq("uid=#{LibC.getuid} pid_set=true")
    PER_EDGE_LOG.should eq(["opened app"])
    client.close
    per_edge_eventually { PER_EDGE_LOG.size == 2 }
    PER_EDGE_LOG.should eq(["opened app", "closed app"])
    handler.edges.should be_empty
  end

  it_on_capsicum "runs on_edge_closed once when an edge traps" do
    with_trap_capture do |traps|
      PER_EDGE_LOG.clear
      a, b = seqpacket_pair
      edge = FreeBSD::Privsep::Edge.new(b, peer: "app", local: "db")
      edge.serve(PerEdgeSvcHandler.new(edge)).start
      # A raw peer sending garbage: the edge traps and closes.
      a.write(Bytes.new(64) { |i| ((i &* 37 &+ 11) % 256).to_u8 })
      traps.next.kind.violation?.should be_true
      per_edge_eventually { PER_EDGE_LOG.includes?("closed app") }
      PER_EDGE_LOG.count("closed app").should eq(1)
      a.close
    end
  end

  it_on_capsicum "does not call on_edge_closed for an edge that never started" do
    PER_EDGE_LOG.clear
    _a, b = seqpacket_pair
    edge = FreeBSD::Privsep::Edge.new(b, peer: "app", local: "db")
    edge.serve(PerEdgeSvcHandler.new(edge))
    edge.close
    PER_EDGE_LOG.should be_empty
  end

  it_on_capsicum "Daemon: one handler per accepted client, closed callbacks, state bounded by max_clients" do
    dir = per_edge_dir
    path = File.join(dir, "d.sock")
    PER_EDGE_LOG.clear
    built = [] of PerEdgeSvcHandler
    daemon = FreeBSD::Privsep::Daemon.new(PerEdgeSvc,
      ->(edge : FreeBSD::Privsep::Edge) { PerEdgeSvcHandler.new(edge).tap { |h| built << h } },
      socket: path, allow_uids: [LibC.getuid.to_i], max_clients: 2, log: IO::Memory.new).start
    begin
      one = PerEdgeSvc::Client.connect(path)
      two = PerEdgeSvc::Client.connect(path)
      one.bump.should eq(1)
      one.bump.should eq(2)
      two.bump.should eq(1) # its own counter
      one.whoami.should eq("uid=#{LibC.getuid} pid_set=true")
      built.size.should eq(2)
      built.map(&.edge.peer).uniq!.should eq(["uid:#{LibC.getuid}"])
      # A third client is refused before a handler is built for it.
      three = PerEdgeSvc::Client.connect(path)
      expect_raises(FreeBSD::Privsep::PeerGoneError | FreeBSD::Privsep::TimeoutError) { three.bump }
      built.size.should eq(2)
      daemon.refused.should eq(1)
      one.close
      per_edge_eventually { PER_EDGE_LOG.count(&.starts_with?("closed")) == 1 }
      per_edge_eventually { daemon.clients == 1 }
      # The slot is free again and the new client starts from zero.
      four = PerEdgeSvc::Client.connect(path)
      four.bump.should eq(1)
      two.close
      four.close
      per_edge_eventually { PER_EDGE_LOG.count(&.starts_with?("closed")) == 3 }
    ensure
      daemon.stop
      FileUtils.rm_rf(dir)
    end
  end

  it_on_capsicum "Daemon: a block factory may take the edge" do
    dir = per_edge_dir
    path = File.join(dir, "d.sock")
    daemon = FreeBSD::Privsep::Daemon.new(PerEdgeSvc, socket: path, allow_uids: [LibC.getuid.to_i],
      log: IO::Memory.new) { |edge| PerEdgeSvcHandler.new(edge) }.start
    begin
      client = PerEdgeSvc::Client.connect(path)
      client.whoami.should eq("uid=#{LibC.getuid} pid_set=true")
      client.close
    ensure
      daemon.stop
      FileUtils.rm_rf(dir)
    end
  end

  it_on_capsicum "Sandbox.define: `with: ->(edge)` builds one handler per client edge" do
    unless File.exists?(PER_EDGE_BIN)
      fixture = File.join(__DIR__, "fixtures", "per_edge.cr")
      build = Process.run(CRYSTAL_BIN, ["build", fixture, "-o", PER_EDGE_BIN] + CRYSTAL_BUILD_FLAGS,
        output: Process::Redirect::Inherit, error: Process::Redirect::Inherit)
      raise "fixture build failed" unless build.success?
    end
    stdout = IO::Memory.new
    stderr = IO::Memory.new
    status = Process.run(PER_EDGE_BIN, output: stdout, error: stderr)
    status.exit_code.should eq(0), stderr.to_s
    out = stdout.to_s
    out.should contain("main whoami: peer=main local=db creds=yes")
    out.should contain("main bump: 1 2")
    out.should contain("other poke: 1") # `other` has its own counter, not main's
    out.should contain("main bump: 3")
  end
end

Spec.after_suite do
  File.delete(PER_EDGE_BIN) if File.exists?(PER_EDGE_BIN)
end
