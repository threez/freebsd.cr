require "./spec_helper"

private alias Throttle = FreeBSD::Jail::Throttle

describe FreeBSD::Jail::Throttle do
  it "matches a vnet jail's traffic on the host side of its interfaces" do
    Throttle.definition(40000, 40001, interfaces: ["epair0a"]).to_s.should eq(<<-PF)
      match in on epair0a all dnpipe(40001, 40000)
      match out on epair0a all dnpipe(40000, 40001)

      PF
  end

  it "matches any other jail's traffic by its addresses" do
    Throttle.definition(40000, 40001, addresses: ["192.0.2.10", "2001:db8::10"]).to_s.should eq(<<-PF)
      match out inet from 192.0.2.10 to any dnpipe(40001, 40000)
      match out inet6 from 2001:db8::10 to any dnpipe(40001, 40000)
      match in inet from any to 192.0.2.10 dnpipe(40000, 40001)
      match in inet6 from any to 2001:db8::10 dnpipe(40000, 40001)

      PF
  end

  it "needs interfaces or addresses" do
    expect_raises(ArgumentError) { Throttle.definition(40000, 40001) }
  end

  it "allocates two free pipe numbers" do
    Throttle.free_pipes([] of Int32).should eq({40000, 40001})
    Throttle.free_pipes([1, 40000, 40003]).should eq({40004, 40005})
    expect_raises(FreeBSD::Jail::ThrottleError) { Throttle.free_pipes(Throttle::PIPES.to_a) }
  end

  it "recognizes the anchor calls that evaluate the throttle anchors" do
    Throttle.calls_anchors?("throttle/*").should be_true
    Throttle.calls_anchors?("/throttle/*").should be_true
    Throttle.calls_anchors?("throttle").should be_true
    Throttle.calls_anchors?("*").should be_true
    Throttle.calls_anchors?("throttle/web").should be_false
    Throttle.calls_anchors?("other/*").should be_false
    Throttle.calls_anchors?(nil).should be_false
  end

  it "names the anchor after the jail" do
    Throttle.anchor("web").should eq("throttle/web")
  end
end
