require "./fuzz_support"
require "../src/freebsd/services/zfs"

# The fuzzer has to find what it is for: handlers that break the `dispatch`
# contract (an escaping exception, a leaked descriptor, a hang) are reported,
# and the signature parser reads the real APIs.
private class BrokenDispatcher < FreeBSD::Privsep::Dispatcher
  def initialize(@mode : Symbol)
  end

  def api_id : UInt64
    0_u64
  end

  def dispatch(op : String, payload : Bytes, fds : Array(Int32)) : FreeBSD::Privsep::Outcome
    case @mode
    when :escapes then raise ArgumentError.new("decoder bug") if payload.size > 40
    when :leaks   then nil # keeps the descriptors it was given
    else               fds.each { |handle| LibC.close(handle) }
    end
    FreeBSD::Privsep::Outcome.new(FreeBSD::Privsep::FrameKind::Reply, Bytes.empty)
  end
end

private SIGNATURE = "Test{rpc(grow(volume : String, size : String));rpc(attach(name : String, device : IO::FileDescriptor, log : IO::FileDescriptor))}"

describe "the fuzzer" do
  it_on_capsicum "reads rpc names, parameters and descriptors from an API signature" do
    rpcs = Fuzz.rpcs(SIGNATURE)
    rpcs.map(&.name).should eq(["grow", "attach"])
    rpcs[0].params.map(&.name).should eq(["volume", "size"])
    rpcs[1].params.select { |param| Fuzz.fd_param?(param) }.map(&.name).should eq(["device", "log"])
    zfs = Fuzz.rpcs(FreeBSD::Services::Zfs::Api::API_SIGNATURE)
    zfs.size.should be > 10
    zfs.find! { |rpc| rpc.name == "create_template_from" }.params.size.should eq(4)
  end

  it_on_capsicum "reports an exception that escapes dispatch" do
    findings = Fuzz.run("broken", SIGNATURE, BrokenDispatcher.new(:escapes), iterations: 60)
    findings.map(&.kind).should contain("escaped ArgumentError")
  end

  it_on_capsicum "reports descriptors the handler does not close" do
    findings = Fuzz.run("broken", SIGNATURE, BrokenDispatcher.new(:leaks), iterations: 60)
    findings.map(&.kind).should contain("descriptor leak")
  end

  it_on_capsicum "accepts a handler that keeps the contract" do
    Fuzz.run("fine", SIGNATURE, BrokenDispatcher.new(:fine), iterations: 60).should be_empty
  end

  it_on_capsicum "is deterministic for a seed" do
    rpc = Fuzz.rpcs(SIGNATURE).first
    a = Array.new(20) { |i| Fuzz.payload(Random.new(Fuzz::SEED + i), rpc) }
    b = Array.new(20) { |i| Fuzz.payload(Random.new(Fuzz::SEED + i), rpc) }
    a.should eq(b)
  end
end
