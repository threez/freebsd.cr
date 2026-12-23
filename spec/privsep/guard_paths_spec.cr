require "./spec_helper"

include FreeBSD::Privsep

# Test hook: pretend the accounting window started long ago.
class FreeBSD::Privsep::Guard
  def age_window(by : Time::Span) : Nil
    @window_start -= by
  end
end

describe FreeBSD::Privsep::Limits do
  it "refuses nonsensical limits" do
    expect_raises(ArgumentError, /max_frame/) { Limits.new(max_frame: 0) }
    expect_raises(ArgumentError, /max_fds/) { Limits.new(max_fds: -1) }
    expect_raises(ArgumentError, /max_fds/) { Limits.new(max_fds: 256) }
    expect_raises(ArgumentError, /max_in_flight/) { Limits.new(max_in_flight: 0) }
    expect_raises(ArgumentError, /rate/) { Limits.new(rate: 0) }
    expect_raises(ArgumentError, /rate/) { Limits.new(rate: -1.5) }
  end

  it "derives the burst from the rate" do
    Limits.new(rate: 2.5).burst.should eq(3)
    Limits.new(rate: 0.1).burst.should eq(1)
    Limits.new(rate: 5, burst: 9).burst.should eq(9)
    Limits.new.burst.should eq(1)
    Limits.new(max_fds: 0).max_fds.should eq(0)
    Limits.new(max_fds: 255).max_fds.should eq(255)
  end
end

describe FreeBSD::Privsep::Guard do
  it "never counts below zero calls in flight" do
    guard = Guard.new(Limits.new)
    guard.finish_call
    guard.in_flight.should eq(0)
    guard.admit_call!
    guard.in_flight.should eq(1)
    guard.finish_call
    guard.finish_call
    guard.in_flight.should eq(0)
  end

  it "starts a new error-rate window after a second" do
    guard = Guard.new(Limits.new(error_rate: 2, error_budget: 100))
    2.times { guard.record_error! }
    expect_raises(BudgetError, /error rate exceeded/) { guard.record_error! }
    guard.age_window(2.seconds) # the window rolls over: the counter restarts
    guard.record_error!
    guard.errors_total.should eq(4)
  end

  it "enforces the total error budget regardless of the window" do
    guard = Guard.new(Limits.new(error_rate: 100, error_budget: 3))
    3.times { guard.record_error! }
    expect_raises(BudgetError, /error budget exhausted/) { guard.record_error! }
  end

  it "refuses calls beyond the burst allowance and in-flight limit" do
    guard = Guard.new(Limits.new(rate: 1, burst: 1, max_in_flight: 5))
    2.times { guard.admit_call! } # burst 1, enforced with one extra burst of slack
    expect_raises(BudgetError, /rate limit/) { guard.admit_call! }
    flat = Guard.new(Limits.new(max_in_flight: 1))
    flat.admit_call!
    expect_raises(BudgetError, /in flight/) { flat.admit_call! }
  end
end

describe FreeBSD::Privsep::TokenBucket do
  it "waits for a token" do
    bucket = TokenBucket.new(100.0, 1)
    bucket.take?.should be_true
    bucket.take?.should be_false
    started = FreeBSD::Privsep.monotonic
    bucket.take
    (FreeBSD::Privsep.monotonic - started).should be < 200.milliseconds
  end
end
