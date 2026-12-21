require "./spec_helper"

include FreeBSD::Privsep

private record Msg, s : String do
  include FreeBSD::Privsep::Fields
end

# Raw dispatcher: op "echo" echoes (upcased) after `delay`, "fail" fails.
private class EchoDispatcher < Dispatcher
  def initialize(@delay : Time::Span = Time::Span.zero)
  end

  def api_id : UInt64
    42_u64
  end

  def dispatch(op : String, payload : Bytes, fds : Array(Int32)) : Outcome
    msg = Codec.decode(payload, Msg)
    sleep @delay if @delay > Time::Span.zero
    case op
    when "echo" then Outcome.new(FrameKind::Reply, Codec.encode(Msg.new(msg.s.upcase)))
    when "fail" then Outcome.new(FrameKind::Error, Codec.encode(Msg.new("failed")))
    else             raise ProtocolError.new("unknown op #{op}")
    end
  end
end

private def echo_pair(limits = Limits.new, delay = Time::Span.zero, expects : UInt64? = 42_u64)
  a, b = seqpacket_pair
  server = Edge.new(b, peer: "client", local: "server", limits: limits, dispatcher: EchoDispatcher.new(delay)).start
  client = Edge.new(a, peer: "server", local: "client", limits: limits, expects: expects).start
  {client, server}
end

private def echo(client : Edge, s : String, op = "echo") : String
  Codec.decode(client.call(op, Codec.encode(Msg.new(s))).payload, Msg).s
end

describe FreeBSD::Privsep::Edge do
  it_on_capsicum "calls the peer's dispatcher" do
    with_trap_capture do |traps|
      client, _server = echo_pair
      echo(client, "hi").should eq("HI")
      traps.none?.should be_true
    end
  end

  it_on_capsicum "returns error frames to the caller" do
    with_trap_capture do |_traps|
      client, _server = echo_pair
      client.call("fail", Codec.encode(Msg.new("x"))).kind.should eq(FrameKind::Error)
    end
  end

  it_on_capsicum "multiplexes concurrent calls" do
    with_trap_capture do |_traps|
      client, _server = echo_pair(delay: 50.milliseconds)
      results = Channel(String).new(20)
      started = FreeBSD::Privsep.monotonic
      20.times { |i| spawn { results.send echo(client, "m#{i}") } }
      got = Array.new(20) { results.receive }
      (FreeBSD::Privsep.monotonic - started).should be < 500.milliseconds # not 20 * 50ms
      got.sort.should eq((0...20).map { |i| "M#{i}" }.sort!)
    end
  end

  it_on_capsicum "times out a call and drops the late reply without trapping" do
    with_trap_capture do |traps|
      client, _server = echo_pair(delay: 200.milliseconds)
      expect_raises(FreeBSD::Privsep::TimeoutError) do
        client.call("echo", Codec.encode(Msg.new("slow")), timeout: 20.milliseconds)
      end
      sleep 300.milliseconds # late reply arrives
      traps.none?.should be_true
      client.closed?.should be_false
    end
  end

  it_on_capsicum "fails pending calls with PeerGoneError when the peer goes away" do
    with_trap_capture do |_traps|
      client, server = echo_pair(delay: 200.milliseconds)
      spawn { sleep 20.milliseconds; server.close }
      expect_raises(FreeBSD::Privsep::PeerGoneError) { echo(client, "x") }
      client.closed?.should be_true
    end
  end

  it_on_capsicum "runs the peer-gone handler on EOF" do
    gone = Channel(TrapEvent).new(1)
    FreeBSD::Privsep.on_peer_gone { |e| gone.send(e) }
    begin
      client, server = echo_pair
      echo(client, "x")
      server.close
      event = gone.receive
      event.kind.should eq(TrapKind::PeerGone)
      event.peer.should eq("server")
    ensure
      FreeBSD::Privsep.reset_handlers
    end
  end

  describe "handshake" do
    it_on_capsicum "traps when the peer serves another API" do
      with_trap_capture do |traps|
        client, _server = echo_pair(expects: 7_u64)
        expect_raises(FreeBSD::Privsep::PeerGoneError) { echo(client, "x") }
        traps.next.reason.should contain("serves API")
      end
    end

    it_on_capsicum "traps when the peer claims another process name" do
      with_trap_capture do |traps|
        a, b = seqpacket_pair
        Edge.new(b, peer: "client", local: "impostor", dispatcher: EchoDispatcher.new).start
        Edge.new(a, peer: "server", local: "client", expects: 42_u64).start
        traps.next.reason.should contain("impostor")
      end
    end

    it_on_capsicum "traps when the first frame is not HELLO" do
      with_trap_capture do |traps|
        a, b = seqpacket_pair
        Edge.new(b, peer: "client", local: "server", dispatcher: EchoDispatcher.new).start
        send_raw_record(a, raw_message("call", id: 1_u64, op: "echo"))
        traps.next.reason.should contain("expected HELLO")
      end
    end
  end

  describe "traps" do
    it_on_capsicum "traps on an undecodable payload" do
      with_trap_capture do |traps|
        client, server = echo_pair
        # `s` must be a string; send a number (raw, as a hostile peer would).
        a, b = seqpacket_pair
        server2 = Edge.new(b, peer: "client", local: "server", dispatcher: EchoDispatcher.new).start
        send_raw_record(a, raw_hello("client"))
        send_raw_record(a, raw_message("call", id: 1_u64, op: "echo", extra: [nv_number("s", 5_u64)]))
        event = traps.next
        event.kind.should eq(TrapKind::Violation)
        event.process.should eq("server")
        server2.closed?.should be_true
        client.closed?.should be_false
        server.closed?.should be_false
      end
    end

    it_on_capsicum "traps on a CALL to a side that serves nothing" do
      with_trap_capture do |traps|
        a, b = seqpacket_pair
        server = Edge.new(b, peer: "client", local: "server").start
        client = Edge.new(a, peer: "server", local: "client").start
        expect_raises(FreeBSD::Privsep::PeerGoneError) { echo(client, "x") }
        traps.next.reason.should contain("serves nothing")
        server.closed?.should be_true
      end
    end

    it_on_capsicum "traps on a reply to an id never issued" do
      with_trap_capture do |traps|
        a, b = seqpacket_pair
        server = Wire.new(b)
        Edge.new(a, peer: "server", local: "client").start
        server.send_hello("server", 0_u64)
        server.send(FrameKind::Reply, 999_u32, "")
        traps.next.reason.should contain("unknown request id")
      end
    end

    it_on_capsicum "traps when the peer exceeds max_in_flight" do
      with_trap_capture do |traps|
        a, b = seqpacket_pair
        Edge.new(b, peer: "client", local: "server", limits: Limits.new(max_in_flight: 2),
          dispatcher: EchoDispatcher.new(200.milliseconds)).start
        # A hostile client that ignores the limit (raw wire, no self-throttle).
        raw = Wire.new(a)
        raw.send_hello("client", 0_u64)
        3.times { |i| raw.send(FrameKind::Call, (i + 1).to_u32, "echo", Codec.encode(Msg.new("x"))) }
        event = traps.next
        event.kind.should eq(TrapKind::Budget)
        event.reason.should contain("in flight")
      end
    end

    it_on_capsicum "self-throttles an honest client below max_in_flight" do
      with_trap_capture do |traps|
        client, _server = echo_pair(limits: Limits.new(max_in_flight: 2), delay: 20.milliseconds)
        done = Channel(Nil).new(6)
        6.times { spawn { echo(client, "x"); done.send(nil) } }
        6.times { done.receive }
        traps.none?.should be_true
      end
    end

    it_on_capsicum "traps when the peer exceeds the rate limit" do
      with_trap_capture do |traps|
        a, b = seqpacket_pair
        Edge.new(b, peer: "client", local: "server", limits: Limits.new(rate: 5, burst: 2),
          dispatcher: EchoDispatcher.new).start
        raw = Wire.new(a)
        raw.send_hello("client", 0_u64)
        5.times { |i| raw.send(FrameKind::Call, (i + 1).to_u32, "echo", Codec.encode(Msg.new("x"))) }
        event = traps.next
        event.kind.should eq(TrapKind::Budget)
        event.reason.should contain("rate limit")
      end
    end

    it_on_capsicum "makes an honest client wait for rate tokens instead of tripping the limit" do
      with_trap_capture do |traps|
        client, _server = echo_pair(limits: Limits.new(rate: 20, burst: 1))
        started = FreeBSD::Privsep.monotonic
        4.times { echo(client, "x") }
        (FreeBSD::Privsep.monotonic - started).should be >= 100.milliseconds
        traps.none?.should be_true
      end
    end

    it_on_capsicum "traps when the error rate is exceeded" do
      with_trap_capture do |traps|
        client, _server = echo_pair(limits: Limits.new(error_rate: 3))
        begin
          10.times { client.call("fail", Codec.encode(Msg.new("x"))) }
        rescue FreeBSD::Privsep::PeerGoneError
        end
        event = traps.next
        event.kind.should eq(TrapKind::Budget)
        event.reason.should contain("error rate")
      end
    end

    it_on_capsicum "traps when the total error budget is exhausted" do
      with_trap_capture do |traps|
        client, _server = echo_pair(limits: Limits.new(error_budget: 4, error_rate: 1000))
        begin
          10.times { client.call("fail", Codec.encode(Msg.new("x"))) }
        rescue FreeBSD::Privsep::PeerGoneError
        end
        traps.next.reason.should contain("error budget")
      end
    end
  end
end
