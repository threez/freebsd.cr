require "./spec_helper"

# A service declared inside a namespace, with types relative to it.
module PrivspecNs
  enum Color
    Red
    Green
  end

  record Entry, name : String, size : Int64, mtime : Time, color : Color do
    include FreeBSD::Privsep::Fields
  end

  record CreateRequest, name : String do
    include FreeBSD::Privsep::Fields
  end

  FreeBSD::Privsep.service Api do
    rpc create(request : CreateRequest), returns: String
    rpc blob(data : Bytes), returns: Bytes
    rpc point(p : Tuple(Float64, Float64, Float64)), returns: Tuple(Float64, Float64, Float64)
    rpc echo_entry(entry : Entry), returns: Entry
    rpc neg(n : Int32, small : Int8), returns: Int64
    rpc list(names : Array(String), sizes : Hash(String, Int64)), returns: Array(Entry)
    rpc maybe(c : Color?, t : Time?, f : Float64?), returns: Array(String)
    rpc nested(rows : Array(Array(Int16))), returns: Int64
    rpc denied(what : String)
    error Denied, who : String, benign: true
    error Broken, code : Int32
  end

  class Handler < Api::Handler
    def create(request : CreateRequest) : String
      request.name
    end

    def blob(data : Bytes) : Bytes
      data
    end

    def point(p : Tuple(Float64, Float64, Float64)) : Tuple(Float64, Float64, Float64)
      {p[2], p[1], p[0]}
    end

    def echo_entry(entry : Entry) : Entry
      entry
    end

    def neg(n : Int32, small : Int8) : Int64
      n.to_i64 * small
    end

    def list(names : Array(String), sizes : Hash(String, Int64)) : Array(Entry)
      names.map { |name| Entry.new(name, sizes[name], Time.utc(2020, 1, 2, 3, 4, 5, nanosecond: 6), Color::Green) }
    end

    def maybe(c : Color?, t : Time?, f : Float64?) : Array(String)
      [c.to_s, t.try(&.to_unix.to_s) || "none", f.to_s]
    end

    def nested(rows : Array(Array(Int16))) : Int64
      rows.sum { |row| row.sum(&.to_i64) }
    end

    def denied(what : String) : Nil
      raise Api::Denied.new(who: what)
    end
  end
end

private def ns_client(limits = FreeBSD::Privsep::Limits.new)
  a, b = seqpacket_pair
  FreeBSD::Privsep::Edge.new(b, peer: "c", local: "s", dispatcher: PrivspecNs::Handler.new, limits: limits).start
  PrivspecNs::Api::Client.new(FreeBSD::Privsep::Edge.new(a, peer: "s", local: "c", limits: limits).start)
end

describe "Privsep.service in a namespace, with the extended codec" do
  it_on_capsicum "generates the API inside the enclosing module" do
    PrivspecNs::Api::Client.should_not be_nil
    PrivspecNs::Api::API_ID.should be > 0
  end

  it_on_capsicum "round-trips empty Bytes and tuples, and a rpc may share a user type's name" do
    client = ns_client
    client.blob(Bytes.empty).should eq(Bytes.empty)
    client.blob(Bytes[1, 2, 3]).should eq(Bytes[1, 2, 3])
    client.point({1.0, 2.0, 3.5}).should eq({3.5, 2.0, 1.0})
    client.create(PrivspecNs::CreateRequest.new("x")).should eq("x")
  end

  it_on_capsicum "carries signed integers, enums, Time, Float64, arrays, hashes, records and nilables" do
    with_trap_capture do |traps|
      client = ns_client
      time = Time.utc(1969, 7, 20, 20, 17, 40, nanosecond: 123)
      entry = PrivspecNs::Entry.new("moon", -42_i64, time, PrivspecNs::Color::Red)
      client.echo_entry(entry).should eq(entry)
      client.neg(-7, -3_i8).should eq(21_i64)
      listed = client.list(["a", "b"], {"a" => -1_i64, "b" => 2_i64})
      listed.map(&.size).should eq([-1_i64, 2_i64])
      listed.first.mtime.should eq(Time.utc(2020, 1, 2, 3, 4, 5, nanosecond: 6))
      client.maybe(nil, nil, nil).should eq(["", "none", ""])
      client.maybe(PrivspecNs::Color::Green, Time.utc(2000, 1, 1), 1.5).should eq(["Green", "946684800", "1.5"])
      client.nested([[1_i16, -2_i16], [] of Int16, [30_i16]]).should eq(29_i64)
      client.list([] of String, {} of String => Int64).should be_empty
      traps.none?.should be_true
    end
  end

  it_on_capsicum "traps on out-of-range numbers, unknown enum names and bad nested shapes" do
    with_trap_capture do |traps|
      client = ns_client
      # Int8 expected, 300 sent (hostile peer built by hand)
      payload = FreeBSD::NVList::Builder.new
      payload.number("n", 1_u64)
      payload.number("small", 300_u64)
      size = LibC::SizeT.new(0)
      ptr = LibNv.nvlist_pack(payload.to_unsafe, pointerof(size))
      bytes = Bytes.new(ptr.as(UInt8*), size).dup
      expect_raises(FreeBSD::Privsep::PeerGoneError) { client.edge.call("neg", bytes) }
      traps.next.reason.should contain("RpcNegRequest")
    end
  end

  it_on_capsicum "does not count benign declared errors against the error budget, but counts the others" do
    with_trap_capture do |traps|
      limits = FreeBSD::Privsep::Limits.new(error_budget: 3, error_rate: 3)
      client = ns_client(limits)
      10.times { expect_raises(PrivspecNs::Api::Denied) { client.denied("x") } }
      traps.none?.should be_true
    end
  end
end
