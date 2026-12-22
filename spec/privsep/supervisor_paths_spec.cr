require "./spec_helper"

# Failure and abuse paths of the graph supervisor (`Privsep::Graph`) and of
# the spawner client. The code runs in main and in graph children and ends in
# `_exit`, so the paths that exit run in a `pdfork`ed child of the spec
# process; the rest is driven in-process over socket pairs.

module FreeBSD::Privsep::Graph
  # Test access to the private pieces and to the class state.
  def self.t_reset : Nil
    @@specs = nil
    @@main_edges = nil
    @@fds = nil
    @@named_pds = nil
    @@pds = nil
    @@dynamic_peers = nil
    @@dynamic_builders = nil
    @@dynamic_expected = 0
    @@dynamic_seen.clear
    @@exit_handler = nil
    @@audit = nil
    @@failing = false
  end

  def self.t_accept_dynamic(op : String, payload : Bytes, fds : Array(Int32)) : Nil
    accept_dynamic(op, payload, fds)
  end

  def self.t_reap(name : String, kill : Bool) : ::Process::Status?
    reap(name, kill)
  end

  def self.t_emit(event : ChildExit) : Nil
    emit_exit(event)
  end

  def self.t_restart_child(spec : RestartSpec, trapped : Bool, reason : String) : Nil
    restart_child(spec, trapped, reason)
  end

  def self.t_child_down(spec : RestartSpec, trapped : Bool, reason : String) : Nil
    child_down(spec, trapped, reason)
  end

  def self.t_failing=(value : Bool)
    @@failing = value
  end
end

module FreeBSD::Privsep::Graph::Spawner
  def self.t_fd=(fd : Int32)
    @@fd = fd
  end
end

private alias Graph = FreeBSD::Privsep::Graph

private def noop_build : Proc(UNIXSocket, Nil)
  ->(_socket : UNIXSocket) { nil }
end

private def register(name : String, policy : Graph::Restart = Graph::Restart::OnFailure,
                     min : Time::Span = 1.hour, max : Time::Span = 2.hours) : Graph::RestartSpec
  Graph.register_restart(name, 0, 0, 1, policy, min, max, noop_build)
  Graph.specs[name]
end

private def child_exit(**options) : Graph::ChildExit
  Graph::ChildExit.new(process: options[:process]? || "web", status: options[:status]?, trapped: options[:trapped]? || false,
    reason: options[:reason]? || "", restart_in: options[:restart_in]?)
end

private def eventually(within : Time::Span = 2.seconds, &) : Bool
  deadline = Time.instant + within
  until yield
    return false if Time.instant > deadline
    sleep 10.milliseconds
  end
  true
end

# Run *block* with STDERR redirected into a pipe; returns what it wrote.
private def capture_stderr(&) : String
  reader, writer = IO.pipe
  saved = FreeBSD::Privsep.dup_fd(2)
  LibC.dup2(writer.fd, 2)
  begin
    yield
  ensure
    LibC.dup2(saved, 2)
    LibC.close(saved)
    writer.close
  end
  text = reader.gets_to_end
  reader.close
  text
end

# Run *block* in a forked copy of this process (what a graph process is), with
# its STDERR captured. The block returns the exit code to use when it returns.
# Returns the exit code (or nil if it had to be killed) and STDERR.
private def in_forked(timeout : Time::Span = 4.seconds, &block : -> Int32) : {Int32?, String}
  reader, writer = IO.pipe
  reader.read_timeout = timeout
  pd = FreeBSD::Capsicum.pdfork do
    reader.close
    LibC.dup2(writer.fd, 2)
    block.call
  end
  writer.close
  text = begin
    reader.gets_to_end
  rescue IO::TimeoutError
    ""
  end
  reader.close
  status = pd.wait(timeout)
  if status.nil?
    pd.kill(Signal::KILL)
    pd.wait(2.seconds)
  end
  pd.close
  {status.try(&.exit_code), text}
end

# A started edge pair: main's edge (`peer` is the child's name) and the
# child's. Both ends talk to each other in this process.
private def edge_pair(peer : String, main_local : String = "main") : {FreeBSD::Privsep::Edge, FreeBSD::Privsep::Edge}
  a, b = seqpacket_pair
  main = FreeBSD::Privsep::Edge.new(a, peer: peer, local: main_local, any_peer: true)
  child = FreeBSD::Privsep::Edge.new(b, peer: main_local, local: peer, any_peer: true)
  {main, child}
end

private def grant_fd : Int32
  a, _b = seqpacket_pair
  FreeBSD::Privsep.dup_fd(a.fd)
end

describe FreeBSD::Privsep::Graph do
  describe "descriptors handed over by main" do
    it_on_capsicum "closes the descriptor of a control frame it refuses, and traps" do
      Graph.t_reset
      begin
        grant = FreeBSD::Privsep::Codec.encode(Graph::EdgeGrant.new("ghost"))
        # unknown op
        fd = grant_fd
        expect_raises(FreeBSD::Privsep::ProtocolError, /unknown control op/) { Graph.t_accept_dynamic("bogus", grant, [fd]) }
        fd_open?(fd).should be_false
        # the right op with the wrong number of descriptors
        two = [grant_fd, grant_fd]
        expect_raises(FreeBSD::Privsep::ProtocolError, /unknown control op/) { Graph.t_accept_dynamic("edge", grant, two) }
        two.any? { |handle| fd_open?(handle) }.should be_false
        expect_raises(FreeBSD::Privsep::ProtocolError, /unknown control op/) { Graph.t_accept_dynamic("edge", grant, [] of Int32) }
        # an edge for a peer this process never declared
        fd = grant_fd
        expect_raises(FreeBSD::Privsep::ProtocolError, /undeclared peer/) { Graph.t_accept_dynamic("edge", grant, [fd]) }
        fd_open?(fd).should be_false
        # an undecodable payload
        fd = grant_fd
        expect_raises(FreeBSD::Privsep::Error) { Graph.t_accept_dynamic("edge", Bytes[1, 2, 3, 4], [fd]) }
        fd_open?(fd).should be_false
      ensure
        Graph.t_reset
      end
    end

    it_on_capsicum "builds the edge for a declared peer, and counts a peer once" do
      Graph.t_reset
      begin
        built = [] of UNIXSocket
        Graph.register_dynamic("store", ->(socket : UNIXSocket) { built << socket; nil })
        Graph.expect_dynamic(1)
        grant = FreeBSD::Privsep::Codec.encode(Graph::EdgeGrant.new("store"))
        Graph.t_accept_dynamic("edge", grant, [grant_fd])
        Graph.t_accept_dynamic("edge", grant, [grant_fd]) # a second grant for the same peer: built, not counted
        built.size.should eq(2)
        Graph.await_dynamic # must not block: everything expected arrived
        built.each(&.close)
      ensure
        Graph.t_reset
      end
    end
  end

  describe "reconnecting a restarted process to its peers" do
    it_on_capsicum "skips a peer it has no edge to, and does nothing for a process without an edge" do
      Graph.t_reset
      begin
        spec = register("web1")
        Graph.declare_dynamic("web1", ["ghost"])
        Graph.connect_dynamic("web1") # no edge of the process itself, no edge to the peer: nothing to do
        main, remote = edge_pair("store")
        Graph.main_edges << main
        grants = Channel(String).new(4)
        remote.on_control_fd { |_op, payload, fds| fds.each { |h| LibC.close(h) }; grants.send(FreeBSD::Privsep::Codec.decode(payload, Graph::EdgeGrant).peer) }
        main.start
        remote.start
        Graph.declare_dynamic("web1", ["store"])
        spec.edge.should be_nil
        Graph.connect_dynamic("web1") # the peer is there, the process has no edge yet
        select
        when grants.receive
          raise "granted an edge to a process that is not running"
        when timeout(100.milliseconds)
        end
        main.close
      ensure
        Graph.t_reset
      end
    end

    it_on_capsicum "hands both sides a new edge, and shrugs off a peer that is gone" do
      Graph.t_reset
      begin
        spec = register("web2")
        store_main, store = edge_pair("store")
        own_main, own = edge_pair("web2")
        Graph.main_edges << store_main
        spec.edge = own_main
        store_grants = Channel(String).new(4)
        own_grants = Channel(String).new(4)
        store.on_control_fd { |_op, payload, fds| fds.each { |h| LibC.close(h) }; store_grants.send(FreeBSD::Privsep::Codec.decode(payload, Graph::EdgeGrant).peer) }
        own.on_control_fd { |_op, payload, fds| fds.each { |h| LibC.close(h) }; own_grants.send(FreeBSD::Privsep::Codec.decode(payload, Graph::EdgeGrant).peer) }
        [store_main, store, own_main, own].each(&.start)
        Graph.declare_dynamic("web2", ["store"])
        Graph.connect_all_dynamic
        store_grants.receive.should eq("web2")
        own_grants.receive.should eq("store")
        # the peer's edge is gone: the grant fails, which must not raise
        store_main.close
        Graph.connect_dynamic("web2")
        select
        when own_grants.receive
          raise "the process got a grant for a peer that is gone"
        when timeout(100.milliseconds)
        end
        own_main.close
      ensure
        Graph.t_reset
      end
    end
  end

  describe "reaping" do
    it_on_capsicum "has nothing to reap for an unknown name" do
      Graph.t_reset
      Graph.t_reap("nobody", true).should be_nil
      Graph.t_reap("nobody", false).should be_nil
    end

    it_on_capsicum "survives a process descriptor that is already closed" do
      Graph.t_reset
      begin
        pd = FreeBSD::Capsicum.pdfork { 0 }
        pd.wait(2.seconds)
        pd.close
        Graph.named_pds << {"gone", pd}
        Graph.pds << pd
        Graph.t_reap("gone", true) # the kill raises: "already gone"
        Graph.named_pds.should be_empty
        Graph.pds.should be_empty
      ensure
        Graph.t_reset
      end
    end

    it_on_capsicum "kills a process that ignores the polite wait, and kills at once when told to" do
      Graph.t_reset
      begin
        slow = FreeBSD::Capsicum.pdfork { sleep 30.seconds; 0 }
        Graph.named_pds << {"slow", slow}
        Graph.pds << slow
        started = Time.instant
        status = Graph.t_reap("slow", false) # not trapped: waits a second, then kills
        (Time.instant - started).should be > 900.milliseconds
        status.not_nil!.success?.should be_false
        quick = FreeBSD::Capsicum.pdfork { sleep 30.seconds; 0 }
        Graph.named_pds << {"quick", quick}
        Graph.pds << quick
        started = Time.instant
        Graph.t_reap("quick", true).not_nil!.success?.should be_false
        (Time.instant - started).should be < 1.second
      ensure
        Graph.t_reset
      end
    end
  end

  describe "reporting an ended process" do
    it_on_capsicum "logs to STDERR without a handler, for every shape of event" do
      Graph.t_reset
      begin
        ok = Process::Status[0]
        failed = Process::Status[3]
        text = capture_stderr do
          Graph.t_emit(child_exit(status: failed, restart_in: 2.seconds))
          Graph.t_emit(child_exit(status: ok))
          Graph.t_emit(child_exit(trapped: true, reason: "bad frame", restart_in: 1.second))
        end
        text.should contain("process web ended (3); restarting in 00:00:02")
        text.should contain("ended (0); not restarted")
        text.should contain("unknown status, trapped: bad frame); restarting in")
      ensure
        Graph.t_reset
      end
    end

    it_on_capsicum "does not let a failing handler stop the restart" do
      Graph.t_reset
      begin
        Graph.on_exit { |_event| raise "handler bug" }
        Graph.t_emit(child_exit(restart_in: 1.second)) # does not raise
        seen = [] of String
        Graph.on_exit { |event| seen << event.reason }
        Graph.t_emit(child_exit(reason: "x"))
        seen.should eq(["x"])
      ensure
        Graph.t_reset
      end
    end

    it_on_capsicum "keeps control characters and length of a child's text out of the log" do
      Graph.sanitize("a\nb\e[31mc\0d\r", 64).should eq("a?b?[31mc?d?")
      Graph.sanitize("tab\there", 64).should eq("tab?here")
      Graph.sanitize("ok", 2).should eq("ok")
      Graph.sanitize("abcdef", 3).should eq("abc...")
      Graph.sanitize("\xffbad", 64).should eq("\u{fffd}bad")
      Graph.sanitize("é" * 300, Graph::MAX_REASON).size.should eq(Graph::MAX_REASON + 3)
    end
  end

  describe "supervising a restartable process" do
    it_on_capsicum "restarts it when it reports a trap, once, with the child's text sanitized" do
      Graph.t_reset
      begin
        events = Channel(Graph::ChildExit).new(4)
        Graph.on_exit { |event| events.send(event) }
        spec = register("web3")
        main, child = edge_pair("web3")
        Graph.attach_restartable("web3", main)
        spec.running?.should be_true
        main.start
        child.start
        report = Graph::TrapReport.new("web3", "x", "line1\nline2 " + "z" * 400, 0_u32)
        child.send_control(Graph::CONTROL_TRAP, FreeBSD::Privsep::Codec.encode(report))
        event = select
        when e = events.receive then e
        when timeout(2.seconds) then raise "no exit event"
        end
        event.trapped.should be_true
        event.reason.should start_with("line1?line2 zzz")
        event.reason.should end_with("...")
        event.restart_in.should eq(1.hour)
        FreeBSD::Privsep.restarting?("web3").should be_true
        spec.running?.should be_false
        # the edge is closed by the restart; further reports and the EOF find the process already down
        child.close
        select
        when events.receive
          raise "reported the same ending twice"
        when timeout(300.milliseconds)
        end
      ensure
        Graph.t_reset
        FreeBSD::Privsep.mark_restarting("web3", false)
      end
    end

    it_on_capsicum "treats an unknown control op from a restartable process as a violation, and restarts it" do
      Graph.t_reset
      begin
        events = Channel(Graph::ChildExit).new(4)
        Graph.on_exit { |event| events.send(event) }
        register("web4")
        main, child = edge_pair("web4")
        Graph.attach_restartable("web4", main)
        main.start
        child.start
        child.send_control("evil-op", Bytes.empty)
        event = select
        when e = events.receive then e
        when timeout(2.seconds) then raise "no exit event"
        end
        event.trapped.should be_true
        event.reason.should contain("unknown control op evil-op")
      ensure
        Graph.t_reset
        FreeBSD::Privsep.mark_restarting("web4", false)
      end
    end

    it_on_capsicum "restarts it when it just disappears" do
      Graph.t_reset
      begin
        events = Channel(Graph::ChildExit).new(4)
        Graph.on_exit { |event| events.send(event) }
        register("web5", Graph::Restart::Always)
        main, child = edge_pair("web5")
        Graph.attach_restartable("web5", main)
        main.start
        child.start
        child.close
        event = select
        when e = events.receive then e
        when timeout(2.seconds) then raise "no exit event"
        end
        event.trapped.should be_false
        event.restart_in.should_not be_nil
      ensure
        Graph.t_reset
        FreeBSD::Privsep.mark_restarting("web5", false)
      end
    end
  end

  describe "a process that is reported down twice" do
    it_on_capsicum "is restarted once, and not at all while the group is failing" do
      Graph.t_reset
      begin
        events = Channel(Graph::ChildExit).new(4)
        Graph.on_exit { |event| events.send(event) }
        spec = register("web9")
        spec.running = true
        Graph.t_child_down(spec, true, "first")
        Graph.t_child_down(spec, false, "second") # trap, then EOF of the same ending
        events.receive.reason.should eq("first")
        select
        when events.receive
          raise "restarted twice"
        when timeout(200.milliseconds)
        end
        spec.running = true
        code, _text = in_forked do
          Graph.t_failing = true
          Graph.t_child_down(spec, true, "late")
          sleep 100.milliseconds
          0
        end
        code.should eq(0)
      ensure
        Graph.t_reset
        FreeBSD::Privsep.mark_restarting("web9", false)
      end
    end
  end

  describe "descriptor bookkeeping before the runtime exists" do
    it_on_capsicum "keeps only its own pair ends, and a second pass finds them already closed" do
      Graph.t_reset
      begin
        Graph.create_pairs(2)
        fds = Graph.fds.dup
        pairs = [{"a", "b"}, {"x", "y"}]
        Graph.keep_only("b", pairs)
        fd_open?(fds[0]).should be_false
        fd_open?(fds[1]).should be_true
        fds[2..].any? { |handle| fd_open?(handle) }.should be_false
        Graph.keep_only("b", pairs) # everything else is -1 by now
        fd_open?(fds[1]).should be_true
        sock = Graph.socket(0, 1)
        sock.closed?.should be_false
        expect_raises(FreeBSD::Privsep::Error, /not owned by/) { Graph.socket(0, 1) } # handed out once
        expect_raises(FreeBSD::Privsep::Error, /not owned by/) { Graph.socket(0, 0) } # never ours
        sock.close
      ensure
        Graph.t_reset
      end
    end
  end

  describe "ending processes" do
    it_on_capsicum "exits 0 when the code of a run block returns" do
      code, _text = in_forked { Graph.run_done; 1 }
      code.should eq(0)
    end

    it_on_capsicum "does not die of a stdout that cannot be flushed" do
      code, _text = in_forked do
        STDOUT.sync = false
        STDOUT.print "unflushed"
        LibC.close(1) # the flush at exit now fails
        Graph.run_done
        1
      end
      code.should eq(0)
    end

    it_on_capsicum "fails the group: audit, then exit, whatever the audit sink does" do
      Graph.t_reset
      code, text = in_forked do
        Graph.on_audit { |event| STDERR.puts "audited #{event.reason}" }
        Graph.fail!(FreeBSD::Privsep::TrapEvent.new("main", "kms", "a reason", FreeBSD::Privsep::TrapKind::Violation), 70)
      end
      code.should eq(70)
      text.should contain("kms")
      text.should contain("audited a reason")
      text.should contain("shutting down process group")

      code, text = in_forked do
        Graph.on_audit { |_event| raise "audit sink is broken" }
        Graph.fail!(FreeBSD::Privsep::TrapEvent.new("main", "kms", "gone", FreeBSD::Privsep::TrapKind::PeerGone), 69)
      end
      code.should eq(69) # a compromised group is not kept alive by its audit sink
      text.should contain("peer kms gone (gone)")
    end

    it_on_capsicum "kills the children it still has, also one whose descriptor is already closed" do
      code, _text = in_forked do
        closed = FreeBSD::Capsicum.pdfork { 0 }
        closed.wait(2.seconds)
        closed.close
        Graph.pds << closed
        Graph.pds << FreeBSD::Capsicum.pdfork { sleep 30.seconds; 0 }
        Graph.fail!(FreeBSD::Privsep::TrapEvent.new("main", "x", "r", FreeBSD::Privsep::TrapKind::Budget), 70)
      end
      code.should eq(70)
    end

    it_on_capsicum "exits at once with the second code when a second edge reports during teardown" do
      code, text = in_forked do
        Graph.on_audit do |_event|
          spawn { Graph.fail!(FreeBSD::Privsep::TrapEvent.new("main", "other", "second", FreeBSD::Privsep::TrapKind::Violation), 71) }
          Fiber.yield
          sleep 1.second # still tearing down when the second report arrives
        end
        Graph.fail!(FreeBSD::Privsep::TrapEvent.new("main", "kms", "first", FreeBSD::Privsep::TrapKind::Violation), 70)
      end
      code.should eq(71)
      text.should contain("first")
      text.should_not contain("second")
    end

    it_on_capsicum "still exits when STDERR is gone before the final flush" do
      code, _text = in_forked do
        Graph.on_audit do |_event|
          STDERR.sync = false
          STDERR.print "unflushed"
          LibC.close(2) # the flush at exit now fails
        end
        Graph.fail!(FreeBSD::Privsep::TrapEvent.new("main", "kms", "r", FreeBSD::Privsep::TrapKind::Violation), 70)
      end
      code.should eq(70)
    end
  end

  describe "main's supervision of its children" do
    it_on_capsicum "fails the group on a trap of main itself" do
      code, text = in_forked do
        Graph.supervise_main([] of FreeBSD::Privsep::Edge)
        FreeBSD::Privsep.trap!(FreeBSD::Privsep::TrapEvent.new("main", "kms", "violated", FreeBSD::Privsep::TrapKind::Violation))
        1
      end
      code.should eq(70)
      text.should contain("kms")
      text.should contain("violated")
    end

    it_on_capsicum "fails the group on a control op it does not know, from a child" do
      code, text = in_forked do
        main, child = edge_pair("kms")
        Graph.supervise_main([main])
        main.start
        child.start
        child.send_control("not-a-trap", Bytes.empty)
        sleep 3.seconds
        1
      end
      code.should eq(70)
      text.should contain("unknown control op not-a-trap")
    end

    it_on_capsicum "attributes a child's trap report to the edge it came on, and defends the log" do
      code, text = in_forked do
        main, child = edge_pair("kms")
        Graph.supervise_main([main])
        main.start
        child.start
        report = Graph::TrapReport.new("root", "innocent\nFAKE LOG LINE", "r\e[2J" + "q" * 400, 99_u32)
        child.send_control(Graph::CONTROL_TRAP, FreeBSD::Privsep::Codec.encode(report))
        sleep 3.seconds
        1
      end
      code.should eq(70)
      text.should contain("kms reports trap (violation)") # unknown kind 99: a violation, attributed to the edge
      text.should_not contain("root reports")
      text.should_not contain("\nFAKE LOG LINE")
      text.should_not contain("\e")
      text.should contain("...")
    end
  end

  describe "a graph child's supervision" do
    it_on_capsicum "reports a trap to main before exiting 70" do
      a, b = seqpacket_pair
      reports = Channel(String).new(2)
      main = FreeBSD::Privsep::Edge.new(a, peer: "kms", local: "main", any_peer: true)
      main.on_control { |op, payload| reports.send("#{op}:#{FreeBSD::Privsep::Codec.decode(payload, Graph::TrapReport).reason}") }
      main.start
      code, text = in_forked do
        a.close
        child = FreeBSD::Privsep::Edge.new(b, peer: "main", local: "kms", any_peer: true)
        Graph.supervise_child(child)
        child.start
        FreeBSD::Privsep.trap!(FreeBSD::Privsep::TrapEvent.new("kms", "engine", "bad call", FreeBSD::Privsep::TrapKind::Violation))
        1
      end
      b.close
      code.should eq(70)
      text.should contain("trap (violation) peer=engine: bad call")
      select
      when report = reports.receive then report.should eq("trap:bad call")
      when timeout(2.seconds) then raise "main got no trap report"
      end
    end

    it_on_capsicum "exits 70 without a report when its edge to main is already closed" do
      _a, b = seqpacket_pair
      code, text = in_forked do
        child = FreeBSD::Privsep::Edge.new(b, peer: "main", local: "kms", any_peer: true)
        Graph.supervise_child(child)
        child.close
        FreeBSD::Privsep.trap!(FreeBSD::Privsep::TrapEvent.new("kms", "engine", "late", FreeBSD::Privsep::TrapKind::Budget))
        1
      end
      code.should eq(70)
      text.should contain("late")
    end

    it_on_capsicum "exits 70 even when main is gone and the report cannot be sent" do
      a, b = seqpacket_pair
      a.close
      code, text = in_forked do
        child = FreeBSD::Privsep::Edge.new(b, peer: "main", local: "kms", any_peer: true) # not started: it has not noticed yet
        Graph.supervise_child(child)
        FreeBSD::Privsep.trap!(FreeBSD::Privsep::TrapEvent.new("kms", "engine", "orphan", FreeBSD::Privsep::TrapKind::Violation))
        1
      end
      code.should eq(70)
      text.should contain("orphan")
    end
  end

  describe "restarting through the spawner" do
    it_on_capsicum "fails the group when there is no spawner (and restarts at once after a long uptime)" do
      Graph.t_reset
      spec = register("web6", Graph::Restart::Always, 0.seconds, 0.seconds)
      code, text = in_forked do
        Graph.t_restart_child(spec, false, "died")
        1
      end
      code.should eq(69)
      text.should contain("spawner")
      text.should contain("shutting down process group")
      text.should contain("process web6 ended")
      Graph.t_reset
    end

    it_on_capsicum "does not start a process once the group is failing" do
      Graph.t_reset
      spec = register("web7", Graph::Restart::Always, 10.milliseconds, 20.milliseconds)
      code, text = in_forked do
        Graph.t_failing = true
        Graph.t_restart_child(spec, true, "x")
        0
      end
      code.should eq(0) # returned: no spawner request, so no 69
      text.should_not contain("cannot restart")
      Graph.t_reset
    end

    it_on_capsicum "backs off and retries when the spawner refuses, and fails closed when it goes away" do
      Graph.t_reset
      spec = register("web8", Graph::Restart::OnFailure, 10.milliseconds, 5.seconds)
      code, text = in_forked do
        a, b = seqpacket_pair
        FreeBSD::Privsep::Graph::Spawner.t_fd = FreeBSD::Privsep.dup_fd(a.fd)
        a.close
        spawn do
          buffer = Bytes.new(8)
          b.read(buffer)
          b.write(Bytes[FreeBSD::Privsep::Graph::Spawner::STATUS_RUNNING]) # refused: the process still runs
          b.read(buffer)
          b.close # and then the spawner dies
        end
        Graph.t_restart_child(spec, false, "died")
        1
      end
      code.should eq(69)
      text.should contain("cannot restart web8: spawner refused: the process still runs")
      text.should contain("shutting down process group")
      spec.next_delay.should eq(10.milliseconds) # (the fork changed its copy only)
      Graph.t_reset
    end
  end
end
