require "./spec_helper"

describe FreeBSD::Privsep::Secret do
  it_on_capsicum "never shows its contents" do
    secret = FreeBSD::Privsep::Secret.new("hunter2".to_slice.dup)
    secret.inspect.should eq("[SECRET]")
    secret.to_s.should eq("[SECRET]")
    "#{secret}".should_not contain("hunter2")
  end

  it_on_capsicum "copies in and wipes the source" do
    source = "hunter2".to_slice.dup
    secret = FreeBSD::Privsep::Secret.new(source)
    source.all?(&.zero?).should be_true
    secret.use { |bytes| String.new(bytes) }.should eq("hunter2")
  end

  it_on_capsicum "reads straight from an IO" do
    secret = FreeBSD::Privsep::Secret.read(IO::Memory.new("0123456789"), 4)
    secret.size.should eq(4)
    secret.use { |bytes| String.new(bytes) }.should eq("0123")
  end

  it_on_capsicum "hands out a read-only view" do
    secret = FreeBSD::Privsep::Secret.new(4)
    secret.use(&.read_only?).should be_true
  end

  it_on_capsicum "refuses use after close" do
    secret = FreeBSD::Privsep::Secret.new(8)
    secret.close
    secret.closed?.should be_true
    expect_raises(FreeBSD::Privsep::Error, /closed/) { secret.use { } }
    secret.close # idempotent
  end
end

describe "FreeBSD::Privsep.harden!" do
  it_on_capsicum "disables tracing and core dumps (checked in a child)" do
    in_sandbox_child do
      raise "already disabled" if FreeBSD::Privsep.trace_disabled?
      FreeBSD::Privsep.harden!
      # Kernel query (not the cached flag): we are not in capability mode.
      raise "tracing still enabled" unless FreeBSD::Privsep.trace_disabled?
      limit = LibC::Rlimit.new
      LibC.getrlimit(4, pointerof(limit)) # RLIMIT_CORE
      raise "core limit #{limit.rlim_cur}" unless limit.rlim_cur == 0 && limit.rlim_max == 0
    end
  end
end
