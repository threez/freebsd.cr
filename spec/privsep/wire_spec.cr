require "./spec_helper"

include FreeBSD::Privsep

private record WireMsg, s : String do
  include FreeBSD::Privsep::Fields
end

private def msg_payload(text : String) : Bytes
  Codec.encode(WireMsg.new(text))
end

private def open_fds : Array(Int32)
  (0..256).select { |fd| fd_open?(fd) }
end

describe FreeBSD::Privsep::Wire do
  it_on_capsicum "round-trips a message" do
    a, b = seqpacket_pair
    wa = Wire.new(a)
    wb = Wire.new(b)
    wa.send(FrameKind::Call, 7_u32, "sign", msg_payload("hello"))
    frame = wb.receive.not_nil!
    frame.kind.should eq(FrameKind::Call)
    frame.id.should eq(7_u32)
    frame.op.should eq("sign")
    Codec.decode(frame.payload, WireMsg).s.should eq("hello")
    frame.fds.should be_empty
  end

  it_on_capsicum "round-trips the handshake" do
    a, b = seqpacket_pair
    Wire.new(a).send_hello("kms", 0xdeadbeef_u64)
    hello = Wire.new(b).receive.not_nil!.hello.not_nil!
    hello.process.should eq("kms")
    hello.serves.should eq(0xdeadbeef_u64)
    hello.wire.should eq(Wire::VERSION.to_u32)
  end

  it_on_capsicum "keeps message boundaries for back-to-back messages" do
    a, b = seqpacket_pair
    wa = Wire.new(a)
    wb = Wire.new(b)
    wa.send(FrameKind::Event, 0_u32, "one", msg_payload("one"))
    wa.send(FrameKind::Event, 0_u32, "two", msg_payload("x" * 100))
    Codec.decode(wb.receive.not_nil!.payload, WireMsg).s.should eq("one")
    Codec.decode(wb.receive.not_nil!.payload, WireMsg).s.size.should eq(100)
  end

  it_on_capsicum "reassembles messages larger than the socket buffer" do
    a, b = seqpacket_pair
    wa = Wire.new(a, max_frame: 4 << 20)
    wb = Wire.new(b, max_frame: 4 << 20)
    big = "z" * (3 << 20)
    spawn { wa.send(FrameKind::Call, 1_u32, "put", msg_payload(big)) }
    Codec.decode(wb.receive.not_nil!.payload, WireMsg).s.should eq(big)
  end

  it_on_capsicum "passes file descriptors under their names, over SEQPACKET and STREAM" do
    [Socket::Type::SEQPACKET, Socket::Type::STREAM].each do |type|
      a, b = UNIXSocket.pair(type)
      wa = Wire.new(a)
      wb = Wire.new(b)
      r, w = IO.pipe
      wa.send(FrameKind::Reply, 1_u32, "", Bytes.empty, [w.fd], ["sink"])
      wa.send(FrameKind::Event, 0_u32, "next", msg_payload("after"))
      frame = wb.receive.not_nil!
      frame.fds.size.should eq(1)
      frame.fd_names.should eq(["sink"])
      io = IO::FileDescriptor.new(handle: frame.fds.first)
      io.puts "through the wire"
      io.flush
      r.gets.should eq("through the wire")
      # a stream keeps working after a descriptor message
      Codec.decode(wb.receive.not_nil!.payload, WireMsg).s.should eq("after")
    end
  end

  it_on_capsicum "returns nil on clean EOF" do
    a, b = seqpacket_pair
    wb = Wire.new(b)
    a.close
    wb.receive.should be_nil
  end

  it_on_capsicum "refuses to send a message above max_frame" do
    a, _b = seqpacket_pair
    wa = Wire.new(a, max_frame: 64)
    expect_raises(FreeBSD::Privsep::Error, /exceeds max_frame/) do
      wa.send(FrameKind::Call, 1_u32, "sign", msg_payload("y" * 100))
    end
  end

  it_on_capsicum "refuses payloads that are not nvlists, reserved argument names and bad op names" do
    a, _b = seqpacket_pair
    wa = Wire.new(a)
    expect_raises(FreeBSD::Privsep::Error, /not a packed nvlist/) { wa.send(FrameKind::Call, 1_u32, "sign", Bytes[1, 2, 3]) }
    expect_raises(FreeBSD::Privsep::Error, /not a valid name/) { wa.send(FrameKind::Call, 1_u32, "no spaces", empty_nvlist) }
    expect_raises(FreeBSD::Privsep::Error, /request id 0/) { wa.send(FrameKind::Call, 0_u32, "sign", empty_nvlist) }
  end

  describe "protocol violations" do
    it_on_capsicum "rejects a header announcing more than max_frame without reading it" do
      a, b = seqpacket_pair
      wb = Wire.new(b, max_frame: 64)
      # Only the 19-byte header, claiming a petabyte: no buffer is sized from it.
      send_raw_record(a, nv_message([] of Bytes, size: 1_u64 << 50)[0, 19])
      expect_raises(ProtocolError, /exceeds max_frame/) { wb.receive }
    end

    it_on_capsicum "rejects garbage" do
      a, b = seqpacket_pair
      wb = Wire.new(b)
      send_raw_record(a, Bytes.new(64) { |i| ((i &* 37 &+ 11) % 256).to_u8 })
      expect_raises(ProtocolError, /magic/) { wb.receive }
    end

    it_on_capsicum "rejects a record that ends before its header's size" do
      a, b = seqpacket_pair
      wb = Wire.new(b)
      full = raw_message("event", op: "x")
      send_raw_record(a, full[0, full.size - 5])
      expect_raises(ProtocolError, /record ended/) { wb.receive }
    end

    it_on_capsicum "rejects EOF inside a message" do
      a, b = seqpacket_pair
      wb = Wire.new(b)
      full = raw_message("event", op: "x")
      send_raw_record(a, full[0, 30])
      a.close
      expect_raises(ProtocolError, /EOF|record ended/) { wb.receive }
    end

    it_on_capsicum "rejects a wrong nvlist version, flags and byte order" do
      [{1_u8, 0_u8, /version/}, {0_u8, 0x80_u8, /big-endian/}, {0_u8, 0x01_u8, /flags/}].each do |version, flags, pattern|
        a, b = seqpacket_pair
        wb = Wire.new(b)
        send_raw_record(a, nv_message([nv_string("_kind", "event")], version: version, flags: flags))
        expect_raises(ProtocolError, pattern) { wb.receive }
      end
    end

    it_on_capsicum "rejects more descriptors than max_fds" do
      a, b = seqpacket_pair
      wb = Wire.new(b, max_fds: 2)
      send_raw_record(a, nv_message([] of Bytes, descriptors: 3_u64))
      expect_raises(ProtocolError, /max_fds/) { wb.receive }
    end

    it_on_capsicum "rejects a duplicate key" do
      a, b = seqpacket_pair
      wb = Wire.new(b)
      send_raw_record(a, raw_message("event", op: "x", extra: [nv_string("_kind", "call")]))
      expect_raises(ProtocolError, /undecodable/) { wb.receive }
    end

    it_on_capsicum "rejects reserved keys of the wrong type, unknown ones and missing ones" do
      bad = [
        {nv_message([nv_number("_kind", 1_u64), nv_string("_op", "x")]), /is not a string/},
        {nv_message([nv_string("_kind", "event"), nv_number("_op", 1_u64)]), /is not a string/},
        {nv_message([nv_string("_kind", "event"), nv_string("_op", "x"), nv_string("_mystery", "1")]), /unknown reserved key/},
        {nv_message([nv_string("_kind", "call"), nv_string("_op", "x")]), /_id missing/},
        {nv_message([nv_string("_kind", "reply"), nv_number("_id", 1_u64), nv_string("_op", "x")]), /_op present/},
        {nv_message([nv_string("_kind", "nonsense"), nv_string("_op", "x")]), /unknown _kind/},
        {nv_message([nv_string("_kind", "event"), nv_string("_op", "bad name!")]), /not valid/},
        {nv_message([nv_string("_kind", "call"), nv_number("_id", 0_u64), nv_string("_op", "x")]), /out of range/},
        {nv_message([nv_string("_kind", "call"), nv_number("_id", 1_u64 << 40), nv_string("_op", "x")]), /out of range/},
        {nv_message([nv_string("_kind", "hello"), nv_string("_process", "p")]), /incomplete hello/},
        {nv_message([nv_string("_op", "x")]), /missing or unknown _kind/},
      ]
      bad.each do |bytes, pattern|
        a, b = seqpacket_pair
        wb = Wire.new(b)
        send_raw_record(a, bytes)
        expect_raises(ProtocolError, pattern) { wb.receive }
      end
    end

    it_on_capsicum "rejects a descriptor count mismatch and closes the received fds" do
      a, b = seqpacket_pair
      wb = Wire.new(b)
      _r, w = IO.pipe
      before = open_fds
      # header says 0 descriptors, but one arrives with the data
      send_raw_record(a, raw_message("event", op: "x"), [w.fd])
      expect_raises(ProtocolError, /descriptors attached to message data/) { wb.receive }
      (open_fds - before).should be_empty
    end

    it_on_capsicum "rejects a message that announces descriptors that never come" do
      a, b = seqpacket_pair
      wb = Wire.new(b)
      send_raw_record(a, nv_message([nv_string("_kind", "event"), nv_string("_op", "x")], descriptors: 1_u64))
      a.close
      expect_raises(ProtocolError, /EOF/) { wb.receive }
    end

    it_on_capsicum "rejects more descriptors in the control message than announced" do
      a, b = seqpacket_pair
      wb = Wire.new(b, max_fds: 4)
      r, w = IO.pipe
      desc = nv_pair(6_u8, "sink", Bytes.new(8))
      send_raw_record(a, nv_message([nv_string("_kind", "event"), nv_string("_op", "x"), desc], descriptors: 1_u64))
      send_raw_record(a, Bytes[0], [w.fd, r.fd])
      before = open_fds
      expect_raises(ProtocolError, /announces 1 descriptors, got 2/) { wb.receive }
      (open_fds - before).should be_empty
    end

    it_on_capsicum "rejects a descriptor pair inside a nested list" do
      a, b = seqpacket_pair
      wb = Wire.new(b)
      _r, w = IO.pipe
      # nested nvlist pair; its header and a descriptor pair inside it
      inner_pairs = [nv_pair(6_u8, "deep", Bytes.new(8)), nv_pair(255_u8, "")]
      inner = nv_message(inner_pairs, descriptors: 1_u64)
      nested = nv_pair(5_u8, "sub", inner, datasize: inner.size.to_u64)
      top = nv_message([nv_string("_kind", "event"), nv_string("_op", "x"), nested], descriptors: 1_u64)
      send_raw_record(a, top)
      send_raw_record(a, Bytes[0], [w.fd])
      expect_raises(ProtocolError) { wb.receive }
    end
  end
end
