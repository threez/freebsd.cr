require "./spec_helper"

include FreeBSD::Privsep

private def open_fd_list : Array(Int32)
  (0..256).select { |fd| fd_open?(fd) }
end

# The two reserved keys every well-formed `event` needs.
private def event_pairs : Array(Bytes)
  [nv_string("_kind", "event"), nv_string("_op", "x")]
end

# A descriptor pair as `Wire` sends it: type 6, 8 bytes holding the index.
private def desc_pair(name : String, index : Int64 = 0_i64) : Bytes
  data = Bytes.new(8)
  IO::ByteFormat::LittleEndian.encode(index, data)
  nv_pair(6_u8, name, data)
end

# An nvpair whose name size field is overwritten (a hostile length).
private def pair_with_namesize(type : UInt8, namesize : UInt16) : Bytes
  pair = nv_pair(type, "n", Bytes.new(8))
  IO::ByteFormat::LittleEndian.encode(namesize, pair[1, 2])
  pair
end

# Feeds `pairs` as a message announcing one descriptor, followed by the
# descriptor record, and returns what `Wire#receive` raises (and checks that
# the descriptor was closed again).
private def hostile_with_fd(pairs : Array(Bytes), descriptors : UInt64 = 1_u64) : ProtocolError
  a, b = seqpacket_pair
  wb = Wire.new(b)
  r, w = IO.pipe
  _ = r
  before = open_fd_list
  send_raw_record(a, nv_message(pairs, descriptors: descriptors))
  send_raw_record(a, Bytes[0], [w.fd])
  error = begin
    wb.receive
    raise "expected a ProtocolError"
  rescue ex : ProtocolError
    ex
  end
  # the pipe's own two ends are open in `before`; the received copy must not remain
  (open_fd_list - before).should be_empty
  a.close
  b.close
  error
end

describe FreeBSD::Privsep::Wire do
  describe "sending" do
    it_on_capsicum "refuses a max_frame smaller than the libnv header" do
      a, _b = seqpacket_pair
      expect_raises(ArgumentError, /at least 19/) { Wire.new(a, max_frame: 18) }
    end

    it_on_capsicum "refuses more descriptors than max_fds" do
      a, _b = seqpacket_pair
      wa = Wire.new(a, max_fds: 1)
      r, w = IO.pipe
      expect_raises(FreeBSD::Privsep::Error, /max_fds is 1/) do
        wa.send(FrameKind::Event, 0_u32, "x", Bytes.empty, [w.fd, r.fd])
      end
    end

    it_on_capsicum "refuses invalid descriptor names" do
      a, _b = seqpacket_pair
      wa = Wire.new(a)
      _r, w = IO.pipe
      ["", "_hidden", "x" * 2048, "a\0b"].each do |name|
        expect_raises(FreeBSD::Privsep::Error, /invalid descriptor name/) do
          wa.send(FrameKind::Reply, 1_u32, "", Bytes.empty, [w.fd], [name])
        end
      end
    end

    it_on_capsicum "refuses a handshake without data or with a bad process name" do
      expect_raises(FreeBSD::Privsep::Error, /hello data missing/) do
        Wire.build_message(FrameKind::Hello, 0_u32, "", Bytes.empty, 0, nil, nil)
      end
      expect_raises(FreeBSD::Privsep::Error, /not a valid name/) do
        Wire.build_message(FrameKind::Hello, 0_u32, "", Bytes.empty, 0, nil, Hello.new("no spaces", 0_u64, 2_u32))
      end
    end

    it_on_capsicum "refuses reply id 0 and bad event names" do
      a, _b = seqpacket_pair
      wa = Wire.new(a)
      expect_raises(FreeBSD::Privsep::Error, /request id 0/) { wa.send(FrameKind::Reply, 0_u32, "", empty_nvlist) }
      expect_raises(FreeBSD::Privsep::Error, /request id 0/) { wa.send(FrameKind::Error, 0_u32, "", empty_nvlist) }
      expect_raises(FreeBSD::Privsep::Error, /not a valid name/) { wa.send(FrameKind::Event, 0_u32, "bad name", empty_nvlist) }
      expect_raises(FreeBSD::Privsep::Error, /not a valid name/) { wa.send(FrameKind::Control, 0_u32, "", empty_nvlist) }
    end

    it_on_capsicum "tells a peer that went away" do
      a, b = seqpacket_pair
      wa = Wire.new(a)
      b.close
      expect_raises(PeerGoneError) { wa.send(FrameKind::Event, 0_u32, "x") }
    end

    it_on_capsicum "validates names" do
      Wire.valid_name?("").should be_false
      Wire.valid_name?("a" * 65).should be_false
      Wire.valid_name?("a" * 64).should be_true
      Wire.valid_name?("Mixed_Case-1.2").should be_true
      ["a b", "a/b", "a\0", "a@", "a[", "a`", "a{", "a:", "a/"].each { |name| Wire.valid_name?(name).should be_false }
    end

    it_on_capsicum "reports its socket state" do
      a, _b = seqpacket_pair
      wa = Wire.new(a)
      wa.closed?.should be_false
      wa.close
      wa.closed?.should be_true
      wa.close # a second close is harmless
    end
  end

  describe "receiving" do
    it_on_capsicum "lets the receiver close the descriptors of a frame" do
      a, b = seqpacket_pair
      wa = Wire.new(a)
      wb = Wire.new(b)
      r, w = IO.pipe
      wa.send(FrameKind::Reply, 1_u32, "", Bytes.empty, [w.fd], ["sink"])
      frame = wb.receive.not_nil!
      handle = frame.fds.first
      fd_open?(handle).should be_true
      frame.close_fds
      fd_open?(handle).should be_false
      frame.fds.should be_empty
      r.close
    end

    it_on_capsicum "skips control messages that are not SCM_RIGHTS" do
      a, b = seqpacket_pair
      wa = Wire.new(a)
      wb = Wire.new(b, max_fds: 32)
      on = 1
      # LOCAL_CREDS: every received message carries an SCM_CREDS cmsg (not SCM_RIGHTS)
      LibC.setsockopt(b.fd, 0, 2, pointerof(on).as(Void*), sizeof(Int32)).should eq(0)
      wa.send(FrameKind::Event, 0_u32, "tick")
      frame = wb.receive.not_nil!
      frame.op.should eq("tick")
      frame.fds.should be_empty
    end

    it_on_capsicum "reads a descriptor sent in the same record batch as a stream" do
      a, b = UNIXSocket.pair(Socket::Type::STREAM)
      wb = Wire.new(b)
      _r, w = IO.pipe
      msg = nv_message(event_pairs + [desc_pair("sink")], descriptors: 1_u64)
      send_raw_record(a, msg)
      send_raw_record(a, Bytes[0], [w.fd])
      wb.receive.not_nil!.fd_names.should eq(["sink"])
    end

    it_on_capsicum "rejects a descriptor message that carries no descriptor" do
      a, b = seqpacket_pair
      wb = Wire.new(b)
      send_raw_record(a, nv_message(event_pairs + [desc_pair("sink")], descriptors: 1_u64))
      send_raw_record(a, Bytes[0])
      expect_raises(ProtocolError, /descriptor message without descriptors/) { wb.receive }
    end

    it_on_capsicum "rejects malformed pairs next to a descriptor and closes the descriptor" do
      sink = desc_pair("sink")
      deep = Array.new(33) { nv_pair(5_u8, "n", Bytes.new(19), datasize: 0_u64) }
      deep_arrays = Array.new(33) { nv_pair(11_u8, "a", Bytes.new(19), datasize: 0_u64, nitems: 1_u64) }
      cases = [
        {[sink, Bytes.new(5)], /truncated nvpair/},
        {[sink, pair_with_namesize(3_u8, 0_u16)], /bad name length/},
        {[sink, pair_with_namesize(3_u8, 2049_u16)], /bad name length/},
        {[sink, pair_with_namesize(3_u8, 3000_u16)], /bad name length/},
        {[sink, nv_pair(3_u8, "n", Bytes.empty, datasize: 1000_u64)], /exceeds the message/},
        {[sink, nv_pair(77_u8, "n", Bytes.new(8))], /unsupported nvpair type 77/},
        {[nv_pair(6_u8, "sink", Bytes.new(4))], /descriptor pair of 4 bytes/},
        {[desc_pair("_sink")], /empty or reserved/},
        {[desc_pair("")], /empty or reserved/},
        {[sink, desc_pair("again", 1_i64)], /more descriptor pairs than descriptors/},
        {[desc_pair("sink", 5_i64)], /out of order/},
        {[sink] + deep, /too deep/},
        {[sink] + deep_arrays, /too deep/},
        {[sink, nv_pair(5_u8, "n", Bytes.empty, datasize: 0_u64)], /truncated nested header/},
        {[sink, nv_pair(11_u8, "a", Bytes.new(19), datasize: 0_u64, nitems: 0_u64)], /bad nvlist array size/},
        {[sink, nv_pair(11_u8, "a", Bytes.new(19), datasize: 0_u64, nitems: 5_u64)], /bad nvlist array size/},
        {[sink, nv_pair(11_u8, "a", Bytes.new(19), datasize: 0_u64, nitems: 2_u64), nv_pair(254_u8, "")], /truncated nested header/},
        {[sink, nv_pair(255_u8, "")], /unbalanced nvlist end/},
        {[sink, nv_pair(11_u8, "a", Bytes.new(19), datasize: 0_u64, nitems: 2_u64), nv_pair(254_u8, "", Bytes.new(19), datasize: 0_u64), nv_pair(254_u8, "")], /undecodable/},
        {[sink, nv_pair(254_u8, "")], /unbalanced array end/},
        {[sink, nv_pair(11_u8, "a", Bytes.new(19), datasize: 0_u64, nitems: 1_u64), nv_pair(255_u8, "")], /unbalanced nvlist end/},
        {[sink, nv_pair(5_u8, "n", Bytes.new(19), datasize: 0_u64)], /unterminated nested nvlist/},
        {[] of Bytes, /announces 1 descriptors, message has 0/},
      ]
      cases.each do |pairs, pattern|
        hostile_with_fd(event_pairs + pairs)
          .message.to_s.should match(pattern)
      end
    end
  end
end
