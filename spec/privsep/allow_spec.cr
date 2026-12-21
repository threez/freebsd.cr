require "./spec_helper"

describe FreeBSD::Privsep::Allow do
  it "allows everything until narrowed" do
    allow = FreeBSD::Privsep::Allow(String).unrestricted
    allow.restricted?.should be_false
    allow.allows?("anything").should be_true
    allow.size.should be_nil
  end

  it "narrows by intersection and never widens" do
    allow = FreeBSD::Privsep::Allow(String).unrestricted
    allow.narrow!(["a", "b", "c"])
    allow.allows?("b").should be_true
    allow.allows?("z").should be_false
    allow.narrow!(["a", "b"])
    allow.to_a.not_nil!.sort.should eq(["a", "b"])
    expect_raises(FreeBSD::Privsep::NotCapableError, /"c"/) { allow.narrow!(["a", "c"]) }
    allow.to_a.not_nil!.sort.should eq(["a", "b"]) # a refused request changes nothing
    allow.narrow!(["a", "c"], strict: false)       # lenient: drops what is not allowed
    allow.to_a.should eq(["a"])
  end

  it "fails closed when empty" do
    allow = FreeBSD::Privsep::Allow(Int32).of([] of Int32)
    allow.empty?.should be_true
    allow.allows?(1).should be_false
    FreeBSD::Privsep::Allow(Int32).none.allows?(0).should be_false
    narrowed = FreeBSD::Privsep::Allow(Int32).unrestricted.narrow([1, 2]).narrow([3])
    narrowed.empty?.should be_true
    narrowed.allows?(1).should be_false
  end

  it "check! raises for a refused value" do
    allow = FreeBSD::Privsep::Allow(String).of(["ok"])
    allow.check!("ok")
    expect_raises(FreeBSD::Privsep::NotCapableError) { allow.check!("no") }
  end

  it "copies independently" do
    a = FreeBSD::Privsep::Allow(String).of(["x", "y"])
    b = a.dup
    b.narrow!(["x"])
    a.allows?("y").should be_true
  end
end

FreeBSD::Privsep.service LimitSvc do
  rpc limit(names : FreeBSD::Privsep::NameList)
  rpc read(name : String), returns: String
  error NotCapable, what : String, benign: true
end

class LimitSvcHandler < LimitSvc::Handler
  @names = FreeBSD::Privsep::Allow(String).unrestricted

  def limit(names : FreeBSD::Privsep::NameList) : Nil
    @names.narrow!(names.names)
  rescue ex : FreeBSD::Privsep::NotCapableError
    raise LimitSvc::NotCapable.new(what: ex.message || "limit")
  end

  def read(name : String) : String
    @names.check!(name)
    "content of #{name}"
  rescue FreeBSD::Privsep::NotCapableError
    raise LimitSvc::NotCapable.new(what: name)
  end
end

describe "limit rpc convention" do
  it_on_capsicum "narrows per connection, only ever narrows, and refusals are benign" do
    with_trap_capture do |traps|
      a, b = seqpacket_pair
      limits = FreeBSD::Privsep::Limits.new(error_budget: 2, error_rate: 2)
      FreeBSD::Privsep::Edge.new(b, peer: "c", local: "s", dispatcher: LimitSvcHandler.new, limits: limits).start
      client = LimitSvc::Client.new(FreeBSD::Privsep::Edge.new(a, peer: "s", local: "c", limits: limits).start)
      client.read("anything").should eq("content of anything")
      client.limit(FreeBSD::Privsep::NameList.new(["a", "b"]))
      client.read("a").should eq("content of a")
      expect_raises(LimitSvc::NotCapable) { client.read("z") }
      expect_raises(LimitSvc::NotCapable) { client.limit(FreeBSD::Privsep::NameList.new(["a", "q"])) }
      client.limit(FreeBSD::Privsep::NameList.new(["a"]))
      expect_raises(LimitSvc::NotCapable) { client.read("b") }
      client.limit(FreeBSD::Privsep::NameList.new([] of String))
      expect_raises(LimitSvc::NotCapable) { client.read("a") }
      # four refusals, more than error_budget (2): benign errors do not count
      traps.none?.should be_true
    end
  end
end
