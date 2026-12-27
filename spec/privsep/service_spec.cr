require "./spec_helper"

FreeBSD::Privsep.service SpecKMS do
  rpc sign(key_id : String, data : Bytes), returns: Bytes
  rpc ping
  rpc double(n : Int32), returns: Int64
  rpc maybe(s : String?), returns: String?
  rpc slow, timeout: 20.milliseconds
  rpc open_log(name : String), returns: IO::FileDescriptor, rights: [:read]
  rpc write_to(sink : IO::FileDescriptor, text : String)
  rpc boom(msg : String)
  rpc rotate(key_id : String)
  event key_rotated(key_id : String)
  event tick
  error KeyNotFound, key_id : String
  error Unavailable
end

FreeBSD::Privsep.service SpecVerbose do
  rpc boom(msg : String)
  expose_errors
end

FreeBSD::Privsep.service SpecOther do
  rpc ping
end

FreeBSD::Privsep.service SpecFeed do
  rpc copy(sink : IO::FileDescriptor, items : Array(Int32))
  event copied(sink : IO::FileDescriptor, items : Array(Int32))
end

class SpecFeedHandler < SpecFeed::Handler
  def copy(sink : IO::FileDescriptor, items : Array(Int32)) : Nil
  end
end

class SpecKMSHandler < SpecKMS::Handler
  def sign(key_id : String, data : Bytes) : Bytes
    raise SpecKMS::KeyNotFound.new(key_id: key_id) unless key_id == "k1"
    Bytes.new(data.size) { |i| data[i] ^ 0x55_u8 }
  end

  def ping : Nil
  end

  def double(n : Int32) : Int64
    n.to_i64 * 2
  end

  def maybe(s : String?) : String?
    s.try(&.upcase)
  end

  def slow : Nil
    sleep 200.milliseconds
  end

  def open_log(name : String) : IO::FileDescriptor
    reader, writer = IO.pipe
    writer.puts "log:#{name}"
    writer.close
    reader
  end

  def write_to(sink : IO::FileDescriptor, text : String) : Nil
    sink.puts text
    sink.close
  end

  def boom(msg : String) : Nil
    raise msg
  end

  def rotate(key_id : String) : Nil
    raise SpecKMS::Unavailable.new if key_id.empty?
    emit_key_rotated(key_id)
    emit_tick
  end
end

class SpecVerboseHandler < SpecVerbose::Handler
  def boom(msg : String) : Nil
    raise msg
  end
end

private def kms_pair
  a, b = seqpacket_pair
  FreeBSD::Privsep::Edge.new(b, peer: "main", local: "kms", dispatcher: SpecKMSHandler.new).start
  SpecKMS::Client.new(FreeBSD::Privsep::Edge.new(a, peer: "kms", local: "main").start)
end

describe "FreeBSD::Privsep.service" do
  it_on_capsicum "generates typed rpcs" do
    with_trap_capture do |traps|
      kms = kms_pair
      kms.sign("k1", Bytes[1, 2, 3]).should eq(Bytes[0x54, 0x57, 0x56])
      kms.ping.should be_nil
      kms.double(21).should eq(42_i64)
      kms.maybe("x").should eq("X")
      kms.maybe(nil).should be_nil
      traps.none?.should be_true
    end
  end

  it_on_capsicum "re-raises declared errors as their class, with fields" do
    with_trap_capture do |_traps|
      kms = kms_pair
      ex = expect_raises(SpecKMS::KeyNotFound) { kms.sign("nope", Bytes[1]) }
      ex.key_id.should eq("nope")
      ex.remote_class.should eq("SpecKMS::KeyNotFound")
      expect_raises(SpecKMS::Unavailable) { kms.rotate("") }
    end
  end

  it_on_capsicum "masks undeclared exception messages by default" do
    with_trap_capture do |_traps|
      kms = kms_pair
      ex = expect_raises(FreeBSD::Privsep::RemoteError) { kms.boom("secret-key-material") }
      ex.message.should eq("internal error")
      ex.message.to_s.should_not contain("secret")
      ex.remote_class.should eq("Exception")
    end
  end

  it_on_capsicum "exposes undeclared exception messages with expose_errors" do
    with_trap_capture do |_traps|
      a, b = seqpacket_pair
      FreeBSD::Privsep::Edge.new(b, peer: "main", local: "v", dispatcher: SpecVerboseHandler.new).start
      client = SpecVerbose::Client.new(FreeBSD::Privsep::Edge.new(a, peer: "v", local: "main").start)
      expect_raises(FreeBSD::Privsep::RemoteError, "detailed") { client.boom("detailed") }
    end
  end

  it_on_capsicum "applies the per-rpc timeout" do
    with_trap_capture do |_traps|
      kms = kms_pair
      expect_raises(FreeBSD::Privsep::TimeoutError) { kms.slow }
    end
  end

  it_on_capsicum "returns a rights-limited descriptor" do
    with_trap_capture do |_traps|
      kms = kms_pair
      log = kms.open_log("x")
      log.gets.should eq("log:x")
      rights = FreeBSD::Capsicum::Capability::Rights.of(log.fd)
      rights.includes?(:read).should be_true
      rights.includes?(:write).should be_false
      rights.includes?(:fcntl).should be_true # FD_IO_RIGHTS unioned in
    end
  end

  it_on_capsicum "passes a descriptor argument and keeps the caller's copy" do
    with_trap_capture do |_traps|
      kms = kms_pair
      reader, writer = IO.pipe
      kms.write_to(writer, "hello via fd")
      reader.gets.should eq("hello via fd")
      writer.closed?.should be_false
    end
  end

  it_on_capsicum "passes a device descriptor (received blocking, no O_NONBLOCK fcntl)" do
    with_trap_capture do |traps|
      kms = kms_pair
      kms.write_to(File.open("/dev/null", "w", blocking: true), "x")
      traps.none?.should be_true
    end
  end

  it_on_capsicum "delivers events to subscribed clients" do
    with_trap_capture do |_traps|
      kms = kms_pair
      got = Channel(String).new(2)
      kms.on_key_rotated { |id| got.send("rotated:#{id}") }
      kms.on_tick { got.send("tick") }
      kms.rotate("k2")
      [got.receive, got.receive].sort.should eq(["rotated:k2", "tick"])
    end
  end

  it_on_capsicum "derives distinct API ids and refuses a mismatched peer" do
    SpecKMS::API_ID.should_not eq(SpecOther::API_ID)
    SpecKMS::API_ID.should eq(FreeBSD::Privsep.api_id(SpecKMS::API_SIGNATURE))
    with_trap_capture do |traps|
      a, b = seqpacket_pair
      FreeBSD::Privsep::Edge.new(b, peer: "main", local: "kms", dispatcher: SpecKMSHandler.new).start
      other = SpecOther::Client.new(FreeBSD::Privsep::Edge.new(a, peer: "kms", local: "main").start)
      expect_raises(FreeBSD::Privsep::PeerGoneError) { other.ping }
      traps.next.reason.should contain("serves API")
    end
  end

  it_on_capsicum "does not leak the descriptor copy when an argument cannot be encoded" do
    with_trap_capture do |_traps|
      client, _server = seqpacket_pair
      feed = SpecFeed::Client.new(FreeBSD::Privsep::Edge.new(client, peer: "server", local: "client"))
      sink = File.open("/dev/null", "w")
      items = Array(Int32).new(FreeBSD::Privsep::Codec::MAX_ITEMS + 1, 0)
      before = FreeBSD::Capsicum.open_descriptors.size
      3.times { expect_raises(ArgumentError) { feed.copy(sink, items) } }
      3.times { expect_raises(ArgumentError) { SpecFeedHandler.new.emit_copied(sink, items) } }
      FreeBSD::Capsicum.open_descriptors.size.should eq(before)
      sink.close
    end
  end

  describe "hostile peers" do
    it_on_capsicum "traps on an unknown op" do
      with_trap_capture do |traps|
        kms = kms_pair
        expect_raises(FreeBSD::Privsep::PeerGoneError) { kms.edge.call("nope", empty_nvlist) }
        traps.next.reason.should contain("unknown op")
      end
    end

    it_on_capsicum "traps on a field of the wrong type instead of aborting" do
      with_trap_capture do |traps|
        kms = kms_pair
        builder = FreeBSD::NVList::Builder.new
        builder.number("key_id", 1_u64) # String expected
        builder.binary("data", Bytes[1])
        size = LibC::SizeT.new(0)
        ptr = LibNv.nvlist_pack(builder.to_unsafe, pointerof(size))
        payload = Bytes.new(ptr.as(UInt8*), size).dup
        expect_raises(FreeBSD::Privsep::PeerGoneError) { kms.edge.call("sign", payload) }
        traps.next.reason.should contain("not a string")
      end
    end

    it_on_capsicum "traps on unexpected descriptors and closes them" do
      with_trap_capture do |traps|
        kms = kms_pair
        _reader, writer = IO.pipe
        payload = FreeBSD::Privsep::Codec.encode(SpecKMS::RpcPingRequest.new)
        expect_raises(FreeBSD::Privsep::PeerGoneError) do
          kms.edge.call("ping", payload, [FreeBSD::Privsep.dup_fd(writer.fd)])
        end
        traps.next.reason.should contain("expected 0 fds")
      end
    end
  end
end
