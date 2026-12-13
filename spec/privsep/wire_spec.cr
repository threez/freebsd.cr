require "./spec_helper"

include FreeBSD::Privsep

describe FreeBSD::Privsep::Wire do
  it_on_capsicum "round-trips a frame" do
    a, b = seqpacket_pair
    wa = Wire.new(a)
    wb = Wire.new(b)
    wa.send(FrameKind::Call, 7_u32, 3_u32, "hello".to_slice)
    frame = wb.receive.not_nil!
    frame.kind.should eq(FrameKind::Call)
    frame.id.should eq(7_u32)
    frame.op.should eq(3_u32)
    String.new(frame.payload).should eq("hello")
    frame.fds.should be_empty
  end

  it_on_capsicum "keeps record boundaries for back-to-back frames" do
    a, b = seqpacket_pair
    wa = Wire.new(a)
    wb = Wire.new(b)
    wa.send(FrameKind::Event, 0_u32, 1_u32, "one".to_slice)
    wa.send(FrameKind::Event, 0_u32, 2_u32, Bytes.new(100, 1_u8))
    String.new(wb.receive.not_nil!.payload).should eq("one")
    wb.receive.not_nil!.payload.size.should eq(100)
  end

  it_on_capsicum "reassembles frames larger than the socket buffer" do
    a, b = seqpacket_pair
    wa = Wire.new(a, max_frame: 4 << 20)
    wb = Wire.new(b, max_frame: 4 << 20)
    big = Bytes.new(3 << 20) { |i| (i % 251).to_u8 }
    spawn { wa.send(FrameKind::Call, 1_u32, 1_u32, big) }
    wb.receive.not_nil!.payload.should eq(big)
  end

  it_on_capsicum "passes file descriptors" do
    a, b = seqpacket_pair
    wa = Wire.new(a)
    wb = Wire.new(b)
    r, w = IO.pipe
    wa.send(FrameKind::Reply, 1_u32, 1_u32, Bytes.empty, [w.fd])
    frame = wb.receive.not_nil!
    frame.fds.size.should eq(1)
    io = IO::FileDescriptor.new(handle: frame.fds.first)
    io.puts "through the wire"
    io.flush
    r.gets.should eq("through the wire")
  end

  it_on_capsicum "returns nil on clean EOF" do
    a, b = seqpacket_pair
    wb = Wire.new(b)
    a.close
    wb.receive.should be_nil
  end

  it_on_capsicum "refuses to send a frame above max_frame" do
    a, _b = seqpacket_pair
    wa = Wire.new(a, max_frame: 16)
    expect_raises(FreeBSD::Privsep::Error, /exceeds max_frame/) do
      wa.send(FrameKind::Call, 1_u32, 1_u32, Bytes.new(17))
    end
  end

  describe "protocol violations" do
    it_on_capsicum "rejects an oversize record" do
      a, b = seqpacket_pair
      wb = Wire.new(b, max_frame: 64)
      send_raw_record(a, raw_frame(2_u8, 1_u32, 1_u32, Bytes.new(200)))
      expect_raises(ProtocolError, /exceeds max_frame/) { wb.receive }
    end

    it_on_capsicum "rejects a short header" do
      a, b = seqpacket_pair
      wb = Wire.new(b)
      send_raw_record(a, Bytes[1, 2, 3])
      expect_raises(ProtocolError, /short header/) { wb.receive }
    end

    it_on_capsicum "rejects a wrong wire version" do
      a, b = seqpacket_pair
      wb = Wire.new(b)
      send_raw_record(a, raw_frame(2_u8, 1_u32, 1_u32, Bytes.empty, version: 9_u8))
      expect_raises(ProtocolError, /wire version/) { wb.receive }
    end

    it_on_capsicum "rejects an unknown frame kind" do
      a, b = seqpacket_pair
      wb = Wire.new(b)
      send_raw_record(a, raw_frame(99_u8, 1_u32, 1_u32, Bytes.empty))
      expect_raises(ProtocolError, /unknown frame kind/) { wb.receive }
    end

    it_on_capsicum "rejects a lying length field" do
      a, b = seqpacket_pair
      wb = Wire.new(b)
      send_raw_record(a, raw_frame(2_u8, 1_u32, 1_u32, Bytes.new(10), len: 4_u32))
      expect_raises(ProtocolError, /length field/) { wb.receive }
    end

    it_on_capsicum "rejects an fd count mismatch and closes the received fds" do
      a, b = seqpacket_pair
      wb = Wire.new(b)
      _r, w = IO.pipe
      send_raw_record(a, raw_frame(2_u8, 1_u32, 1_u32, Bytes.empty, nfds: 0_u8), [w.fd])
      before = (0..256).select { |fd| fd_open?(fd) }
      expect_raises(ProtocolError, /announces 0 fds, got 1/) { wb.receive }
      after = (0..256).select { |fd| fd_open?(fd) }
      # No received fd stays open. (Unrelated fds may close meanwhile, e.g.
      # when the GC finalizes objects of earlier specs, so only new ones count.)
      (after - before).should be_empty
    end

    it_on_capsicum "rejects more fds than max_fds (control truncated)" do
      a, b = seqpacket_pair
      wb = Wire.new(b, max_fds: 1)
      _r, w = IO.pipe
      send_raw_record(a, raw_frame(2_u8, 1_u32, 1_u32, Bytes.empty, nfds: 4_u8), [w.fd, w.fd, w.fd, w.fd])
      expect_raises(ProtocolError, /control message truncated/) { wb.receive }
    end
  end
end
