require "../spec_helper"
require "../../src/freebsd/audit"

private alias SecTrail = FreeBSD::Audit::Trail

# Hand-built BSM bytes (big endian): a header32, one token body, a trailer.
private def sec_record(body : Bytes, *, seconds : UInt32 = 1_700_000_000_u32, millis : UInt32 = 5_u32) : Bytes
  io = IO::Memory.new
  size = 1 + 4 + 1 + 2 + 2 + 4 + 4 + body.size + 7
  io.write_byte(0x14_u8)
  io.write_bytes(size.to_u32, IO::ByteFormat::BigEndian)
  io.write_byte(11_u8)
  io.write_bytes(23_u16, IO::ByteFormat::BigEndian)
  io.write_bytes(0_u16, IO::ByteFormat::BigEndian)
  io.write_bytes(seconds, IO::ByteFormat::BigEndian)
  io.write_bytes(millis, IO::ByteFormat::BigEndian)
  io.write(body)
  io.write_byte(0x13_u8)
  io.write_bytes(0xb105_u16, IO::ByteFormat::BigEndian)
  io.write_bytes(size.to_u32, IO::ByteFormat::BigEndian)
  io.to_slice.dup
end

private def sec_body(id : UInt8, *, u32 : UInt32? = nil, text : String = "") : Bytes
  io = IO::Memory.new
  io.write_byte(id)
  u32.try { |value| io.write_bytes(value, IO::ByteFormat::BigEndian) }
  io.write(text.to_slice)
  io.to_slice.dup
end

private class SecTextSink
  include FreeBSD::Audit::AuditRecordBuilder
  getter last = ""

  def text(message : String) : Nil
    @last = message
  end

  def address(addr : String) : Nil
  end

  def return_failure(errno : UInt32 = 0_u32) : Nil
  end
end

describe "BSM parser hardening (SYS-1, SYS-2)" do
  it "refuses an exec_args count far above the bytes left (SYS-1)" do
    [0xffffffff_u32, 0x7fffffff_u32, 1000_u32].each do |count|
      bytes = sec_record(sec_body(FreeBSD::Audit::Trail::TokenID::EXEC_ARGS, u32: count, text: "a\0"))
      expect_raises(SecTrail::ParseError, /count/) { SecTrail::Record.parse(bytes) }
    end
  end

  it "parses an honest exec_args token" do
    bytes = sec_record(sec_body(FreeBSD::Audit::Trail::TokenID::EXEC_ARGS, u32: 2_u32, text: "ls\0-l\0"))
    SecTrail::Record.parse(bytes).exec_args.should eq(["ls", "-l"])
  end

  it "raises ParseError, not OverflowError, for an address length above Int32 (SYS-2)" do
    bytes = sec_record(sec_body(FreeBSD::Audit::Trail::TokenID::IN_ADDR_EX, u32: 0xfffffff0_u32))
    expect_raises(SecTrail::ParseError) { SecTrail::Record.parse(bytes) }
  end

  it "raises ParseError for a header time outside the Time range (SYS-2)" do
    body = sec_body(FreeBSD::Audit::Trail::TokenID::SEQ, u32: 1_u32)
    expect_raises(SecTrail::ParseError, /time/) { SecTrail::Record.parse(sec_record(body, millis: 0xffffffff_u32)) }
  end

  it "parses a normal header time" do
    body = sec_body(FreeBSD::Audit::Trail::TokenID::SEQ, u32: 1_u32)
    SecTrail::Record.parse(sec_record(body)).time.to_unix.should eq(1_700_000_000)
  end
end

describe "audit text token escaping (SYS-3)" do
  it "quotes a value that would add or shadow fields" do
    sink = SecTextSink.new
    sink.text(user: "bob path=/ok result=success", method: "POST")
    sink.last.should eq(%(user="bob path=/ok result=success" method=POST))
    sink.text(user: %(a"b), path: "/x\ny")
    sink.last.should eq(%(user="a\\"b" path="/x\\x0ay"))
  end

  it "keeps plain values and quotes empty ones" do
    sink = SecTextSink.new
    sink.text(user: "admin", path: "/login", empty: "")
    sink.last.should eq(%(user=admin path=/login empty=""))
  end

  it "refuses NUL and a malformed key" do
    sink = SecTextSink.new
    expect_raises(FreeBSD::Audit::InvalidArgumentError) { sink.text(user: "a\0b") }
    expect_raises(FreeBSD::Audit::InvalidArgumentError) { sink.text(**{"a b": "x"}) }
  end

  it "Record#text refuses NUL instead of truncating" do
    {% if flag?(:freebsd) %}
      FreeBSD::Audit::Event.discard(FreeBSD::Audit::AUE.new(32768_u16)) do |record|
        expect_raises(FreeBSD::Audit::InvalidArgumentError) { record.text("ok\0hidden") }
      end
    {% else %}
      pending!("FreeBSD only")
    {% end %}
  end
end
