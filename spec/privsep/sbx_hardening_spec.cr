require "./spec_helper"

# Sandbox-area hardening: reader traps on any exception, bounded unsent
# replies, sanitised trap reports, owned descriptors, Secret hygiene.

FreeBSD::Privsep.service SbxFdService do
  rpc remember(sink : IO::FileDescriptor)
  rpc hand_out, returns: IO::FileDescriptor, rights: [:read]
end

class SbxFdHandler < SbxFdService::Handler
  class_getter seen : IO::FileDescriptor?
  class_getter given : IO::FileDescriptor?

  def remember(sink : IO::FileDescriptor) : Nil
    @@seen = sink
  end

  def hand_out : IO::FileDescriptor
    reader, writer = IO.pipe
    writer.close
    @@given = reader
    reader
  end
end

private class SbxEchoDispatcher < FreeBSD::Privsep::Dispatcher
  def api_id : UInt64
    42_u64
  end

  def dispatch(op : UInt32, payload : Bytes, fds : Array(Int32)) : FreeBSD::Privsep::Outcome
    FreeBSD::Privsep::Outcome.new(FreeBSD::Privsep::FrameKind::Reply, payload)
  end
end

describe "privsep sandbox hardening" do
  it_on_capsicum "traps (instead of silently losing the reader) when a control handler raises" do
    with_trap_capture do |traps|
      a, b = seqpacket_pair
      server = FreeBSD::Privsep::Edge.new(b, peer: "child", local: "main")
      server.on_control { |_op, _payload| raise OverflowError.new("kind out of range") }
      server.start
      client = FreeBSD::Privsep::Edge.new(a, peer: "main", local: "child").start
      client.send_control(1_u32)
      event = traps.next
      event.kind.should eq(FreeBSD::Privsep::TrapKind::Violation)
      event.reason.should contain("reader failed")
      server.closed?.should be_true
    end
  end

  it_on_capsicum "traps a peer that sends calls but never reads the replies" do
    with_trap_capture do |traps|
      a, b = seqpacket_pair
      limits = FreeBSD::Privsep::Limits.new(max_in_flight: 2)
      FreeBSD::Privsep::Edge.new(b, peer: "client", local: "server", limits: limits,
        dispatcher: SbxEchoDispatcher.new).start
      # A raw peer: says HELLO, then floods calls and never reads.
      wire = FreeBSD::Privsep::Wire.new(a, limits.max_frame, limits.max_fds)
      hello = FreeBSD::Privsep::Hello.new(process: "client", serves: 0_u64, wire: FreeBSD::Privsep::Wire::VERSION.to_u32)
      wire.send(FreeBSD::Privsep::FrameKind::Hello, 0_u32, 0_u32, FreeBSD::Privsep::Codec.encode(hello))
      big = Bytes.new(512 * 1024, 1_u8)
      spawn do
        # Paced, so the calls are never "in flight" together: only the unread
        # replies pile up.
        64.times do |i|
          wire.send(FreeBSD::Privsep::FrameKind::Call, (i + 1).to_u32, 1_u32, big)
          sleep 5.milliseconds
        end
      rescue IO::Error | FreeBSD::Privsep::Error
        # the edge closed on us: that is the point
      end
      event = traps.next(10.seconds)
      event.kind.should eq(FreeBSD::Privsep::TrapKind::Budget)
      event.reason.should contain("does not read replies")
    end
  end

  it "sanitises a child's trap report before it reaches the log" do
    text = "evil\nprivsep[main]: forged line\e[31m" + "x" * 500
    clean = FreeBSD::Privsep::Graph.sanitize(text, 64)
    clean.should_not contain("\n")
    clean.should_not contain("\e")
    clean.size.should be <= 67
    clean.should end_with("...")
    FreeBSD::Privsep::Graph.sanitize("plain text", 64).should eq("plain text")
  end

  it_on_capsicum "refuses a record whose payload is one byte above max_frame" do
    a, b = seqpacket_pair
    receiver = FreeBSD::Privsep::Wire.new(b, 64)
    record = Bytes.new(FreeBSD::Privsep::Wire::HEADER_SIZE + 65)
    record[0] = FreeBSD::Privsep::Wire::VERSION
    record[1] = FreeBSD::Privsep::FrameKind::Call.value
    IO::ByteFormat::BigEndian.encode(1_u32, record[4, 4])
    IO::ByteFormat::BigEndian.encode(1_u32, record[8, 4])
    IO::ByteFormat::BigEndian.encode(65_u32, record[12, 4])
    send_raw_record(a, record)
    expect_raises(FreeBSD::Privsep::ProtocolError, /max_frame/) { receiver.receive }
  end

  it_on_capsicum "accepts a record of exactly max_frame bytes" do
    a, b = seqpacket_pair
    sender = FreeBSD::Privsep::Wire.new(a, 64)
    receiver = FreeBSD::Privsep::Wire.new(b, 64)
    sender.send(FreeBSD::Privsep::FrameKind::Call, 1_u32, 1_u32, Bytes.new(64, 7_u8))
    receiver.receive.not_nil!.payload.size.should eq(64)
  end

  it_on_capsicum "closes descriptors it received, and the one a handler returned" do
    with_trap_capture do |traps|
      a, b = seqpacket_pair
      FreeBSD::Privsep::Edge.new(b, peer: "main", local: "fds", dispatcher: SbxFdHandler.new).start
      client = SbxFdService::Client.new(FreeBSD::Privsep::Edge.new(a, peer: "fds", local: "main").start)
      r, w = IO.pipe
      client.remember(w)
      SbxFdHandler.seen.not_nil!.closed?.should be_true
      got = client.hand_out
      SbxFdHandler.given.not_nil!.closed?.should be_true
      got.closed?.should be_false
      got.close
      r.close
      w.close
      traps.none?.should be_true
    end
  end

  it_on_capsicum "reads a Secret from a File without using the file's heap buffer" do
    path = File.tempname("sbx-secret")
    File.write(path, "0123456789abcdef0123456789abcdef")
    begin
      File.open(path) do |file|
        file.read_buffering?.should be_true
        secret = FreeBSD::Privsep::Secret.read(file, 32)
        file.read_buffering?.should be_true # restored
        secret.use { |bytes| String.new(bytes).should eq("0123456789abcdef0123456789abcdef") }
        secret.close
      end
    ensure
      File.delete?(path)
    end
  end
end

describe "Privsep.wipe" do
  it "zeroes a writable slice and leaves a read-only one" do
    bytes = Bytes[9, 8, 7]
    FreeBSD::Privsep.wipe(bytes)
    bytes.all?(&.zero?).should be_true
    ro = Bytes.new(2, 5_u8, read_only: true)
    FreeBSD::Privsep.wipe(ro)
    ro[0].should eq(5_u8)
  end
end

private class SbxWipeDispatcher < FreeBSD::Privsep::Dispatcher
  class_getter seen : Bytes = Bytes.empty

  def api_id : UInt64
    43_u64
  end

  def dispatch(op : UInt32, payload : Bytes, fds : Array(Int32)) : FreeBSD::Privsep::Outcome
    @@seen = payload
    FreeBSD::Privsep::Outcome.new(FreeBSD::Privsep::FrameKind::Reply, Bytes[1, 2, 3])
  end
end

describe "privsep payload wiping" do
  it_on_capsicum "wipes the received request payload after the dispatch" do
    a, b = seqpacket_pair
    FreeBSD::Privsep::Edge.new(b, peer: "client", local: "server", dispatcher: SbxWipeDispatcher.new).start
    client = FreeBSD::Privsep::Edge.new(a, peer: "server", local: "client", expects: 43_u64).start
    reply = client.call(1_u32, Bytes.new(64, 0x5a_u8))
    reply.payload.should eq(Bytes[1, 2, 3])
    seen = SbxWipeDispatcher.seen
    seen.size.should eq(64)
    # The wipe runs in the server fiber right after the reply is sent.
    200.times do
      break if seen.all?(&.zero?)
      sleep 10.milliseconds
    end
    seen.all?(&.zero?).should be_true
    client.close
  end
end
