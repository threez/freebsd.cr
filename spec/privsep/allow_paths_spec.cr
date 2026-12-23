require "./spec_helper"

# Remaining branches of `Allow` and the list records (`NameList`/`NumberList`).

FreeBSD::Privsep.service NumberSvc do
  rpc total(numbers : FreeBSD::Privsep::NumberList), returns: UInt64
  rpc count(names : FreeBSD::Privsep::NameList), returns: UInt64
end

class NumberSvcHandler < NumberSvc::Handler
  def total(numbers : FreeBSD::Privsep::NumberList) : UInt64
    numbers.numbers.sum(0_u64)
  end

  def count(names : FreeBSD::Privsep::NameList) : UInt64
    names.names.size.to_u64
  end
end

describe FreeBSD::Privsep::Allow do
  it "reports size and contents only while a limit is in place" do
    open = FreeBSD::Privsep::Allow(Int32).unrestricted
    open.size.should be_nil
    open.to_a.should be_nil
    open.empty?.should be_false
    closed = FreeBSD::Privsep::Allow(Int32).of([3, 4, 3])
    closed.restricted?.should be_true
    closed.size.should eq(2)
    closed.to_a.not_nil!.sort.should eq([3, 4])
    FreeBSD::Privsep::Allow(Int32).none.size.should eq(0)
  end

  it "allows_all? needs every value allowed, and an empty list is vacuously fine" do
    allow = FreeBSD::Privsep::Allow(Int32).of([1, 2, 3])
    allow.allows_all?([1, 2]).should be_true
    allow.allows_all?([1, 9]).should be_false
    allow.allows_all?([] of Int32).should be_true
    FreeBSD::Privsep::Allow(Int32).none.allows_all?([1]).should be_false
    FreeBSD::Privsep::Allow(Int32).unrestricted.allows_all?([1, 9]).should be_true
  end

  it "never lets a narrowing request widen it, also when the request repeats values" do
    allow = FreeBSD::Privsep::Allow(Int32).of([1, 2])
    expect_raises(FreeBSD::Privsep::NotCapableError) { allow.narrow!([1, 1, 3]) }
    allow.to_a.not_nil!.sort.should eq([1, 2])
    allow.narrow!([2, 2]).to_a.should eq([2])
  end
end

describe "list records on the wire" do
  it_on_capsicum "carry numbers and names, empty or not" do
    with_trap_capture do |traps|
      a, b = seqpacket_pair
      FreeBSD::Privsep::Edge.new(b, peer: "c", local: "s", dispatcher: NumberSvcHandler.new).start
      client = NumberSvc::Client.new(FreeBSD::Privsep::Edge.new(a, peer: "s", local: "c").start)
      client.total(FreeBSD::Privsep::NumberList.new([1_u64, 2_u64, UInt64::MAX - 10])).should eq(UInt64::MAX - 7)
      client.total(FreeBSD::Privsep::NumberList.new([] of UInt64)).should eq(0)
      client.count(FreeBSD::Privsep::NameList.new(["a", "b"])).should eq(2)
      client.count(FreeBSD::Privsep::NameList.new([] of String)).should eq(0)
      traps.none?.should be_true
    end
  end
end
