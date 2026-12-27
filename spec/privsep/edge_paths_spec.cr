require "./spec_helper"

include FreeBSD::Privsep

# Test hooks into private edge state.
class FreeBSD::Privsep::Edge
  def force_next_id(id : UInt32) : Nil
    @next_id = id
  end

  def late_ids_size : Int32
    @late_ids.size
  end
end

private record BigReply, value : String do
  include FreeBSD::Privsep::Fields
end

# Raw dispatcher with knobs for the paths a well-behaved service never takes.
private class Hooked < Dispatcher
  getter opened = 0
  getter closed = 0

  def initialize(@raise_on_close : Bool = false)
  end

  def api_id : UInt64
    42_u64
  end

  def push(op : String, fds : Array(Int32) = [] of Int32) : Nil
    broadcast(op, empty_nvlist, fds)
  end

  def dispatch(op : String, payload : Bytes, fds : Array(Int32)) : Outcome
    case op
    when "slow"         then sleep 100.milliseconds
    when "big"          then return Outcome.new(FrameKind::Reply, Codec.encode(BigReply.new("x" * 8000)))
    when "no_message"   then raise ProtocolError.new
    when "budget"       then raise BudgetError.new
    when "descriptors"  then fds.each { |handle| LibC.close(handle) }
    when "error"        then return Outcome.new(FrameKind::Error, empty_nvlist)
    when "benign_error" then return Outcome.new(FrameKind::Error, empty_nvlist, benign: true)
    end
    Outcome.new(FrameKind::Reply, empty_nvlist)
  end

  protected def on_edge_opened(edge : Edge) : Nil
    @opened += 1
  end

  protected def on_edge_closed(edge : Edge) : Nil
    @closed += 1
    raise "close failed" if @raise_on_close
  end
end

# A served edge whose peer is a raw socket that already said HELLO.
private def raw_server(dispatcher : Dispatcher = Hooked.new, limits : Limits = Limits.new) : {UNIXSocket, Edge}
  a, b = seqpacket_pair
  edge = Edge.new(b, peer: "client", local: "server", limits: limits, dispatcher: dispatcher).start
  send_raw_record(a, raw_hello("client"))
  {a, edge}
end

# A calling edge whose peer is a raw socket that already said HELLO.
private def raw_client(limits : Limits = Limits.new, expects : UInt64 = 42_u64) : {UNIXSocket, Edge}
  a, b = seqpacket_pair
  edge = Edge.new(a, peer: "server", local: "client", limits: limits, expects: expects).start
  send_raw_record(b, raw_hello("server", 42_u64))
  {b, edge}
end

private def edge_pair(server_limits = Limits.new, client_limits = Limits.new, dispatcher : Dispatcher = Hooked.new)
  a, b = seqpacket_pair
  server = Edge.new(b, peer: "client", local: "server", limits: server_limits, dispatcher: dispatcher).start
  client = Edge.new(a, peer: "server", local: "client", limits: client_limits, expects: 42_u64).start
  {client, server}
end

private def call(edge : Edge, op : String, timeout : Time::Span? = nil) : Frame
  edge.call(op, empty_nvlist, timeout: timeout)
end

private def pipe_fd : Int32
  r, w = IO.pipe
  r.close
  w.fd.tap { w.close_on_finalize = false }
end

# Sends a raw message that carries one descriptor (a hostile peer's frame).
private def send_with_fd(sock : UNIXSocket, pairs : Array(Bytes)) : Nil
  desc = Bytes.new(8)
  _r, w = IO.pipe
  send_raw_record(sock, nv_message(pairs + [nv_pair(6_u8, "sink", desc)], descriptors: 1_u64))
  send_raw_record(sock, Bytes[0], [w.fd])
end

describe FreeBSD::Privsep::Dispatcher do
  it_on_capsicum "attaches an edge once and survives a raising on_edge_closed" do
    with_trap_capture do |_traps|
      disp = Hooked.new(raise_on_close: true)
      _a, server = raw_server(disp)
      disp.attach(server) # already attached: no second on_edge_opened
      disp.opened.should eq(1)
      server.close
      disp.closed.should eq(1)
      disp.edges.should be_empty
      server.close # idempotent
      disp.closed.should eq(1)
    end
  end

  it_on_capsicum "broadcasts to every open edge, skipping closed and vanished ones" do
    with_trap_capture do |_traps|
      disp = Hooked.new
      received = Channel({String, Int32}).new(4)
      a1, b1 = seqpacket_pair
      s1 = Edge.new(b1, peer: "c1", local: "server", dispatcher: disp).start
      c1 = Edge.new(a1, peer: "server", local: "c1", expects: 42_u64)
      c1.on_event { |op, _payload, fds| received.send({op, fds.size}); fds.each { |handle| LibC.close(handle) } }
      c1.start
      # an edge that closed: skipped
      _a2, s2 = raw_server(disp)
      s2.close
      # an edge whose peer vanished before the edge noticed: emit fails, broadcast goes on
      a3, _s3 = raw_server(disp)
      a3.close
      fd = pipe_fd
      disp.push("news", [fd])
      select
      when got = received.receive
        got.should eq({"news", 1})
      when timeout(2.seconds)
        fail "event not delivered"
      end
      fd_open?(fd).should be_false # the originals are closed after the broadcast
      s1.closed?.should be_false
    end
  end
end

describe FreeBSD::Privsep::Edge do
  describe "lifecycle" do
    it_on_capsicum "shuts down at start when the peer is already gone" do
      with_trap_capture do |_traps|
        a, b = seqpacket_pair
        a.close
        edge = Edge.new(b, peer: "client", local: "server", dispatcher: Hooked.new).start
        edge.closed?.should be_true
      end
    end

    it_on_capsicum "reports no credentials for a socket without them" do
      with_trap_capture do |_traps|
        server = TCPServer.new("127.0.0.1", 0)
        client = TCPSocket.new("127.0.0.1", server.local_address.port)
        peer = server.accept
        edge = Edge.new(client, peer: "x", local: "y")
        edge.credentials.should be_nil
        edge.credentials.should be_nil
        client.close
        peer.close
        server.close
      end
    end

    it_on_capsicum "counts the calls being served" do
      with_trap_capture do |_traps|
        client, server = edge_pair
        server.in_flight.should eq(0)
        spawn { call(client, "slow") }
        sleep 30.milliseconds
        server.in_flight.should eq(1)
        sleep 120.milliseconds
        server.in_flight.should eq(0)
      end
    end

    it_on_capsicum "runs all close handlers even when one raises" do
      with_trap_capture do |_traps|
        _a, edge = raw_server
        ran = [] of Int32
        edge.on_close { raise "boom" }
        edge.on_close { ran << 1 }
        edge.close
        ran.should eq([1])
      end
    end

    it_on_capsicum "wraps the request id around" do
      with_trap_capture do |_traps|
        client, _server = edge_pair
        client.force_next_id(UInt32::MAX)
        call(client, "ok").kind.should eq(FrameKind::Reply)
        call(client, "ok").kind.should eq(FrameKind::Reply)
      end
    end
  end

  describe "calling" do
    it_on_capsicum "fails a call when the peer vanished before the edge noticed" do
      with_trap_capture do |_traps|
        peer, client = raw_client
        sleep 20.milliseconds # HELLO read
        peer.close
        expect_raises(PeerGoneError) { call(client, "ok") }
        client.closed?.should be_true
      end
    end

    it_on_capsicum "fails a call waiting for a rate token when the edge closes" do
      with_trap_capture do |_traps|
        limits = Limits.new(rate: 20, burst: 1)
        client, _server = edge_pair(limits, limits)
        call(client, "ok")
        spawn { sleep 10.milliseconds; client.close }
        expect_raises(PeerGoneError) { call(client, "ok") }
      end
    end

    it_on_capsicum "times out waiting for a call slot and for a HELLO" do
      with_trap_capture do |_traps|
        client, _server = edge_pair(client_limits: Limits.new(max_in_flight: 1))
        spawn { call(client, "slow") }
        sleep 20.milliseconds
        expect_raises(TimeoutError, /no free call slot/) { call(client, "ok", timeout: 20.milliseconds) }
        a, _b = seqpacket_pair
        mute = Edge.new(a, peer: "server", local: "client", expects: 42_u64).start
        expect_raises(TimeoutError, /no HELLO/) { call(mute, "ok", timeout: 20.milliseconds) }
      end
    end

    it_on_capsicum "fails a call that waits for a HELLO when the edge closes" do
      with_trap_capture do |_traps|
        a, _b = seqpacket_pair
        mute = Edge.new(a, peer: "server", local: "client", expects: 42_u64).start
        spawn { sleep 10.milliseconds; mute.close }
        expect_raises(PeerGoneError) { call(mute, "ok") }
      end
    end

    it_on_capsicum "reports a restarting peer as such" do
      with_trap_capture do |_traps|
        a, _b = seqpacket_pair
        edge = Edge.new(a, peer: "restarter", local: "client", expects: 42_u64).start
        edge.close
        expect_raises(PeerGoneError) { call(edge, "ok") }.should_not be_a(PeerRestartingError)
        FreeBSD::Privsep.restarting?("nobody").should be_false
        FreeBSD::Privsep.mark_restarting("restarter", true)
        begin
          FreeBSD::Privsep.restarting?("restarter").should be_true
          expect_raises(PeerRestartingError) { call(edge, "ok") }
        ensure
          FreeBSD::Privsep.mark_restarting("restarter", false)
        end
      end
    end

    it_on_capsicum "closes the descriptors of a call that cannot be sent" do
      with_trap_capture do |_traps|
        a, _b = seqpacket_pair
        edge = Edge.new(a, peer: "server", local: "client", expects: 42_u64).start
        edge.close
        fd = pipe_fd
        expect_raises(PeerGoneError) { edge.call("ok", empty_nvlist, [fd]) }
        fd_open?(fd).should be_false
      end
    end
  end

  describe "emitting and control" do
    it_on_capsicum "refuses to emit without a dispatcher, after close, and closes the descriptors" do
      with_trap_capture do |_traps|
        client, server = edge_pair
        fd = pipe_fd
        expect_raises(FreeBSD::Privsep::Error, /serves nothing/) { client.emit("x", empty_nvlist, [fd]) }
        fd_open?(fd).should be_false
        server.close
        fd = pipe_fd
        expect_raises(PeerGoneError) { server.emit("x", empty_nvlist, [fd]) }
        fd_open?(fd).should be_false
      end
    end

    it_on_capsicum "refuses control frames on a closed edge and closes their descriptors" do
      with_trap_capture do |_traps|
        _a, edge = raw_server
        edge.close
        expect_raises(PeerGoneError) { edge.send_control("x") }
        fd = pipe_fd
        expect_raises(PeerGoneError) { edge.send_control("x", empty_nvlist, [fd]) }
        fd_open?(fd).should be_false
      end
    end

    it_on_capsicum "traps once for a violation found outside the reader" do
      with_trap_capture do |traps|
        _a, edge = raw_server
        expect_raises(PeerGoneError, /trapped: bad reply/) { edge.protocol_violation!("bad reply") }
        traps.next.reason.should eq("bad reply")
        expect_raises(PeerGoneError) { edge.protocol_violation!("again") } # edge already closed: no second trap
        traps.none?.should be_true
      end
    end
  end

  describe "oversized replies" do
    it_on_capsicum "answers with an error instead of leaving the caller waiting" do
      with_trap_capture do |traps|
        client, _server = edge_pair(server_limits: Limits.new(max_frame: 4096))
        reply = call(client, "big", timeout: 1.second)
        reply.kind.should eq(FrameKind::Error)
        Codec.decode(reply.payload, ErrorPayload).code.should eq(0)
        call(client, "ok").kind.should eq(FrameKind::Reply)
        traps.none?.should be_true
      end
    end
  end

  describe "late replies" do
    it_on_capsicum "drops late replies without trapping" do
      with_trap_capture do |traps|
        client, _server = edge_pair(client_limits: Limits.new(max_in_flight: 1))
        4.times { expect_raises(TimeoutError) { call(client, "slow", timeout: 3.milliseconds) } }
        sleep 250.milliseconds # all four late replies arrive
        call(client, "ok").kind.should eq(FrameKind::Reply)
        client.late_ids_size.should be <= 4
        traps.none?.should be_true
      end
    end

    it_on_capsicum "does not trip the peer's in-flight guard with calls that timed out" do
      with_trap_capture do |traps|
        limits = Limits.new(max_in_flight: 2)
        client, _server = edge_pair(server_limits: limits, client_limits: limits)
        # The peer still serves the first two when the others are issued.
        5.times { expect_raises(TimeoutError) { call(client, "slow", timeout: 5.milliseconds) } }
        traps.none?.should be_true
        call(client, "ok").kind.should eq(FrameKind::Reply)
        client.closed?.should be_false
      end
    end

    it_on_capsicum "fails a call that waits for a slot when the edge closes" do
      with_trap_capture do |_traps|
        _peer, client = raw_client(limits: Limits.new(max_in_flight: 1))
        sleep 20.milliseconds
        expect_raises(TimeoutError) { call(client, "ok", timeout: 5.milliseconds) }
        spawn { sleep 20.milliseconds; client.close }
        expect_raises(PeerGoneError) { call(client, "ok", timeout: 2.seconds) }
      end
    end

    it_on_capsicum "bounds the remembered ids even when the peer never replies" do
      with_trap_capture do |_traps|
        _peer, client = raw_client(limits: Limits.new(max_in_flight: 1))
        sleep 20.milliseconds
        30.times { expect_raises(TimeoutError) { call(client, "ok", timeout: 1.millisecond) } }
        client.late_ids_size.should be <= 4
      end
    end
  end

  describe "reader failures" do
    it_on_capsicum "traps a handler that raises exceptions without a message" do
      with_trap_capture do |traps|
        [{"proto", "protocol violation", TrapKind::Violation}, {"budget", "budget exceeded", TrapKind::Budget}].each do |op, reason, kind|
          peer, edge = raw_server
          edge.on_control do |name, _|
            raise ProtocolError.new if name == "proto"
            raise BudgetError.new
          end
          send_raw_record(peer, raw_message("control", op: op))
          event = traps.next
          event.reason.should eq(reason)
          event.kind.should eq(kind)
        end
      end
    end

    it_on_capsicum "treats an I/O error in a handler as the peer going away" do
      with_trap_capture do |_traps|
        gone = Channel(TrapEvent).new(1)
        peer, edge = raw_server
        edge.on_peer_gone { |event| gone.send(event) }
        edge.on_control { |_, _| raise IO::Error.new }
        send_raw_record(peer, raw_message("control", op: "x"))
        gone.receive.reason.should eq("I/O error")
        edge.closed?.should be_true
      end
    end

    it_on_capsicum "reports EOF to the process-wide peer-gone handler when the edge has none" do
      gone = Channel(TrapEvent).new(1)
      FreeBSD::Privsep.on_peer_gone { |event| gone.send(event) }
      begin
        peer, _edge = raw_server
        peer.close
        event = gone.receive
        event.kind.should eq(TrapKind::PeerGone)
        event.reason.should eq("EOF")
      ensure
        FreeBSD::Privsep.reset_handlers
      end
    end

    it_on_capsicum "does not report the peer gone after a local close" do
      with_trap_capture do |_traps|
        gone = Channel(TrapEvent).new(1)
        peer, edge = raw_server
        edge.on_peer_gone { |event| gone.send(event) }
        edge.close
        peer.close
        select
        when gone.receive
          fail "peer_gone ran after close"
        when timeout(50.milliseconds)
        end
      end
    end

    it_on_capsicum "traps a handler failure with an exception that is neither protocol nor I/O" do
      with_trap_capture do |traps|
        peer, edge = raw_server
        edge.on_control { |_, _| raise "bug" }
        send_raw_record(peer, raw_message("control", op: "x"))
        traps.next.reason.should eq("reader failed: Exception")
      end
    end
  end

  describe "hostile HELLOs" do
    it_on_capsicum "traps a second HELLO, a HELLO with descriptors and another wire version" do
      with_trap_capture do |traps|
        peer, _edge = raw_server
        send_raw_record(peer, raw_hello("client"))
        traps.next.reason.should contain("duplicate HELLO")

        a, b = seqpacket_pair
        Edge.new(b, peer: "client", local: "server", dispatcher: Hooked.new).start
        hello = [nv_string("_kind", "hello"), nv_string("_process", "client"), nv_number("_api", 0_u64), nv_number("_wire", 2_u64)]
        r = send_with_fd(a, hello)
        _ = r
        traps.next.reason.should contain("fds attached to HELLO")

        a, b = seqpacket_pair
        Edge.new(b, peer: "client", local: "server", dispatcher: Hooked.new).start
        send_raw_record(a, nv_message([nv_string("_kind", "hello"), nv_string("_process", "client"), nv_number("_api", 0_u64), nv_number("_wire", 3_u64)]))
        traps.next.reason.should contain("peer wire version 3")
      end
    end
  end

  describe "hostile frames" do
    it_on_capsicum "traps an EVENT sent to an edge that calls nothing" do
      with_trap_capture do |traps|
        peer, _edge = raw_server
        send_raw_record(peer, raw_message("event", op: "boo"))
        traps.next.reason.should contain("does not call")
      end
    end

    it_on_capsicum "drops an EVENT without a handler, closing its descriptors" do
      with_trap_capture do |traps|
        peer, client = raw_client
        send_with_fd(peer, [nv_string("_kind", "event"), nv_string("_op", "x")])
        sleep 50.milliseconds
        traps.none?.should be_true
        client.closed?.should be_false
      end
    end

    it_on_capsicum "survives event handlers that raise, and traps a ProtocolError from one" do
      with_trap_capture do |traps|
        peer, client = raw_client
        raised = Channel(String).new(2)
        client.on_event do |op, _, _|
          raised.send(op)
          raise ProtocolError.new if op == "proto"
          raise "oops" if op == "bug"
        end
        send_raw_record(peer, raw_message("event", op: "bug"))
        raised.receive.should eq("bug")
        traps.none?.should be_true
        send_raw_record(peer, raw_message("event", op: "proto"))
        raised.receive.should eq("proto")
        traps.next.reason.should eq("protocol violation")
      end
    end

    it_on_capsicum "traps a CONTROL frame with descriptors, or without a handler" do
      with_trap_capture do |traps|
        peer, _edge = raw_server
        send_with_fd(peer, [nv_string("_kind", "control"), nv_string("_op", "x")])
        traps.next.reason.should contain("fds attached to CONTROL")
        peer, _edge = raw_server
        send_raw_record(peer, raw_message("control", op: "x"))
        traps.next.reason.should contain("CONTROL received")
      end
    end

    it_on_capsicum "hands a CONTROL frame with descriptors to its handler" do
      with_trap_capture do |traps|
        peer, edge = raw_server
        got = Channel(Int32).new(1)
        edge.on_control_fd { |_, _, fds| got.send(fds.size); fds.each { |handle| LibC.close(handle) } }
        send_with_fd(peer, [nv_string("_kind", "control"), nv_string("_op", "x")])
        got.receive.should eq(1)
        traps.none?.should be_true
      end
    end

    it_on_capsicum "traps a handler raising protocol or budget errors without a message" do
      with_trap_capture do |traps|
        peer, _edge = raw_server
        send_raw_record(peer, raw_message("call", id: 1_u64, op: "no_message"))
        traps.next.reason.should eq("protocol violation")
        peer, _edge = raw_server
        send_raw_record(peer, raw_message("call", id: 1_u64, op: "budget"))
        traps.next.reason.should eq("budget exceeded")
      end
    end

    it_on_capsicum "closes the descriptors of a call over the in-flight limit" do
      with_trap_capture do |traps|
        peer, _edge = raw_server(limits: Limits.new(max_in_flight: 1))
        send_raw_record(peer, raw_message("call", id: 1_u64, op: "slow"))
        send_with_fd(peer, [nv_string("_kind", "call"), nv_number("_id", 2_u64), nv_string("_op", "slow")])
        traps.next.reason.should contain("in flight")
      end
    end

    it_on_capsicum "counts only genuine errors against the error budget" do
      with_trap_capture do |traps|
        limits = Limits.new(error_budget: 2, error_rate: 100)
        client, _server = edge_pair(limits, limits)
        10.times { call(client, "benign_error").kind.should eq(FrameKind::Error) }
        traps.none?.should be_true
        3.times { call(client, "error") }
        traps.next.reason.should contain("error budget")
      end
    end
  end
end
