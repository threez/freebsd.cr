require "./spec_helper"

describe "FreeBSD::Cpuset.list limits (JAIL-4)" do
  it "refuses a huge range before expanding it" do
    started = Time.instant
    expect_raises(ArgumentError, /0\.\.1023/) { FreeBSD::Cpuset.list("0-2147483647") }
    expect_raises(ArgumentError, /0\.\.1023/) { FreeBSD::Cpuset.list("0-2147483647,0-2147483647,0-2147483647") }
    expect_raises(ArgumentError, /0\.\.1023/) { FreeBSD::Cpuset.list(0..2147483647) }
    expect_raises(ArgumentError, /0\.\.1023/) { FreeBSD::Cpuset.list(0...2147483647) }
    expect_raises(ArgumentError, /0\.\.1023/) { FreeBSD::Cpuset.list(-5..3) }
    expect_raises(ArgumentError, /0\.\.1023/) { FreeBSD::Cpuset.list(1000..1024) }
    expect_raises(ArgumentError, /0\.\.1023/) { FreeBSD::Cpuset.list("5-99999999999999999999") }
    (Time.instant - started).should be < 2.seconds
  end

  it "refuses an overlong list" do
    text = (["0"] * 5000).join(',')
    expect_raises(ArgumentError, /longer than/) { FreeBSD::Cpuset.list(text) }
  end

  it "still parses ordinary lists and ranges" do
    FreeBSD::Cpuset.list("0-3,6").should eq([0, 1, 2, 3, 6])
    FreeBSD::Cpuset.list("0-1023").size.should eq(1024)
    FreeBSD::Cpuset.list(2..4).should eq([2, 3, 4])
    FreeBSD::Cpuset.list(2...4).should eq([2, 3])
    FreeBSD::Cpuset.list(0...1024).size.should eq(1024)
    FreeBSD::Cpuset.list(5).should eq([5])
    FreeBSD::Cpuset.list([3, 1, 3]).should eq([1, 3])
    FreeBSD::Cpuset.list(3..2).should be_empty
  end

  it "reports backwards ranges and garbage" do
    expect_raises(ArgumentError, /backwards/) { FreeBSD::Cpuset.list("5-2") }
    expect_raises(ArgumentError, /not a CPU list/) { FreeBSD::Cpuset.list("a-b") }
  end
end
