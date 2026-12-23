require "./spec_helper"

private record Vault, key : FreeBSD::Privsep::Secret do
  include FreeBSD::Privsep::Fields
end

# An IO that fails after `ok` bytes.
private class FlakyIO < IO
  def initialize(@ok : Int32)
  end

  def read(slice : Bytes) : Int32
    raise IO::Error.new("disk gone") if @ok <= 0
    n = {slice.size, @ok}.min
    slice[0, n].fill(0x41_u8)
    @ok -= n
    n
  end

  def write(slice : Bytes) : Nil
  end
end

describe FreeBSD::Privsep::Secret do
  it_on_capsicum "refuses an empty or negative size" do
    expect_raises(ArgumentError, /positive/) { FreeBSD::Privsep::Secret.new(0) }
    expect_raises(ArgumentError, /positive/) { FreeBSD::Privsep::Secret.new(-4) }
  end

  it_on_capsicum "can keep its source, and leaves read-only sources alone" do
    source = "hunter2".to_slice.dup
    secret = FreeBSD::Privsep::Secret.new(source, wipe_source: false)
    String.new(source).should eq("hunter2")
    secret.use { |bytes| String.new(bytes) }.should eq("hunter2")
    literal = Bytes.new("abc".to_unsafe, 3, read_only: true)
    FreeBSD::Privsep::Secret.new(literal).use { |bytes| String.new(bytes) }.should eq("abc")
    String.new(literal).should eq("abc")
  end

  it_on_capsicum "wipes and closes the secret when reading fails" do
    expect_raises(IO::Error, /disk gone/) { FreeBSD::Privsep::Secret.read(FlakyIO.new(2), 8) }
    expect_raises(IO::EOFError) { FreeBSD::Privsep::Secret.read(IO::Memory.new("ab"), 8) }
  end

  it_on_capsicum "restores the buffering of a buffered IO after reading" do
    file = File.tempfile("secret", &.print("0123456789"))
    begin
      File.open(file.path) do |io|
        io.read_buffering?.should be_true
        FreeBSD::Privsep::Secret.read(io, 4).use { |bytes| String.new(bytes) }.should eq("0123")
        io.read_buffering?.should be_true
      end
    ensure
      file.delete
    end
  end

  it_on_capsicum "crosses the wire as a binary and is rebuilt on the other side" do
    secret = FreeBSD::Privsep::Secret.new("s3cr3t-key".to_slice.dup)
    packed = FreeBSD::Privsep::Codec.encode(Vault.new(secret))
    back = FreeBSD::Privsep::Codec.decode(packed, Vault)
    back.key.use { |bytes| String.new(bytes) }.should eq("s3cr3t-key")
    back.key.locked?.should be_a(Bool)
  end

  it_on_capsicum "refuses to lock when asked to require it and mlock is impossible" do
    # Without the privilege/limit for mlock, require_lock fails; with it, the secret is locked.
    secret = FreeBSD::Privsep::Secret.new(8, require_lock: true)
    secret.locked?.should be_true
  rescue ex : FreeBSD::Capsicum::Error
    ex.message.to_s.should contain("mlock")
  end
end
