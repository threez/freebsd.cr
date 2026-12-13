require "./spec_helper"

alias Rctl = FreeBSD::Rctl

describe FreeBSD::Rctl do
  describe ".amount" do
    it "takes integers, expand_number suffixes and time spans" do
      Rctl.amount(100).should eq(100)
      Rctl.amount("100").should eq(100)
      Rctl.amount("64k").should eq(65_536)
      Rctl.amount("512m").should eq(536_870_912)
      Rctl.amount("2G").should eq(2_147_483_648)
      Rctl.amount("1t").should eq(1_099_511_627_776)
      Rctl.amount("4kb").should eq(4096)
      Rctl.amount(90.minutes).should eq(5400)
    end

    it "rejects what the kernel would not take" do
      expect_raises(ArgumentError) { Rctl.amount(-1) }
      expect_raises(ArgumentError) { Rctl.amount("1.5g") }
      expect_raises(ArgumentError) { Rctl.amount("lots") }
      expect_raises(ArgumentError) { Rctl.amount("9999999e") }
    end
  end

  describe Rctl::Resource do
    it "maps to the kernel's names and units" do
      Rctl::Resource::Memoryuse.kernel_name.should eq("memoryuse")
      Rctl::Resource.from_kernel?("pcpu").should eq(Rctl::Resource::Pcpu)
      Rctl::Resource.from_kernel?("newthing").should be_nil
      Rctl::Resource::Shmsize.bytes?.should be_true
      Rctl::Resource::Maxproc.bytes?.should be_false
      Rctl::Resource::Wallclock.seconds?.should be_true
      Rctl::Resource::Readiops.rate?.should be_true
      Rctl::Resource.values.size.should eq(25)
    end
  end

  describe Rctl::Action do
    it "accepts kernel names, symbols and signals" do
      Rctl::Action.new(:deny).deny?.should be_true
      Rctl::Action.new("THROTTLE").to_s.should eq("throttle")
      Rctl::Action.new(Signal::XCPU).to_s.should eq("sigxcpu")
      Rctl::Action.new(:sigterm).signal.should eq(Signal::TERM)
      Rctl::Action::LOG.signal.should be_nil
      expect_raises(ArgumentError, /unknown rctl action/) { Rctl::Action.new(:explode) }
    end
  end

  describe Rctl::Subject do
    it "builds and parses subjects" do
      Rctl.process(42).to_s.should eq("process:42")
      Rctl.process.id.should eq(Process.pid.to_s)
      Rctl.user(1001).to_s.should eq("user:1001")
      Rctl.user("root").to_s.should eq("user:0")
      Rctl.user("1001").to_s.should eq("user:1001")
      Rctl.loginclass("daemon").to_s.should eq("loginclass:daemon")
      Rctl.jail("web").to_s.should eq("jail:web")
      Rctl::Subject.parse("jail:web").should eq(Rctl.jail("web"))
      Rctl::Subject.parse("u:0").should eq(Rctl.user(0))
    end

    it "rejects ids the rule syntax cannot carry" do
      expect_raises(ArgumentError) { Rctl.jail("a:b") }
      expect_raises(ArgumentError) { Rctl.jail("") }
      expect_raises(ArgumentError) { Rctl::Subject.new(:process, "abc") }
      expect_raises(ArgumentError, /no such user/) { Rctl.user("no-such-user-crspec") }
      expect_raises(Rctl::ParseError) { Rctl::Subject.parse("web") }
      expect_raises(Rctl::ParseError) { Rctl::Subject.parse("zone:web") }
    end

    it "only processes have limits" do
      expect_raises(ArgumentError, /only defined for processes/) { Rctl.jail("x").limits }
    end
  end

  describe Rctl::Rule do
    it "round-trips the kernel's syntax" do
      [
        "user:1001:maxproc:deny=100",
        "user:1001:maxproc:deny=10/process",
        "jail:web:memoryuse:deny=536870912",
        "loginclass:daemon:readbps:throttle=10485760",
        "process:42:cputime:sigxcpu=3600",
        "jail:db:pcpu:log=50/jail",
      ].each do |text|
        rule = Rctl::Rule.parse(text)
        expected = text.ends_with?("/jail") ? text.rchop("/jail") : text # per == subject is implied
        rule.to_s.should eq(expected)
      end
    end

    it "exposes the parts" do
      rule = Rctl::Rule.parse("user:1001:maxproc:deny=10/process")
      rule.subject.should eq(Rctl.user(1001))
      rule.resource.should eq(Rctl::Resource::Maxproc)
      rule.action.should eq(Rctl::Action::DENY)
      rule.amount.should eq(10)
      rule.per.should eq(Rctl::Subject::Kind::Process)
      rule.limit.for(Rctl.jail("x")).to_s.should eq("jail:x:maxproc:deny=10/process")
    end

    it "builds rules with units, symbols and signals" do
      Rctl::Rule.new(Rctl.jail("web"), :memoryuse, "1g").to_s.should eq("jail:web:memoryuse:deny=1073741824")
      Rctl::Rule.new(Rctl.user(5), :cputime, 2.hours, Signal::KILL, :process).to_s
        .should eq("user:5:cputime:sigkill=7200/process")
    end

    it "rejects malformed rules" do
      ["", "jail:web", "jail:web:memoryuse", "jail:web:memoryuse:deny",
       "jail:web:bogus:deny=1", "jail:web:memoryuse:explode=1", "jail:web:memoryuse:deny=1x"].each do |text|
        expect_raises(Rctl::ParseError) { Rctl::Rule.parse(text) }
      end
    end
  end

  describe Rctl::Limits do
    it "collects one limit per directive" do
      limits = Rctl::Limits.new
      limits.memoryuse "512m"
      limits.maxproc 100, action: :log
      limits.readbps "10m", action: :throttle
      limits.cputime 1.hour, action: Signal::XCPU, per: :process
      limits.limit(:pcpu, 50)
      limits.rules_for(Rctl.jail("web")).map(&.to_s).should eq([
        "jail:web:memoryuse:deny=536870912",
        "jail:web:maxproc:log=100",
        "jail:web:readbps:throttle=10485760",
        "jail:web:cputime:sigxcpu=3600/process",
        "jail:web:pcpu:deny=50",
      ])
    end
  end

  it "parses usage and rule lists" do
    usage = Rctl.parse_usage("cputime=3,memoryuse=4096,futureres=1,pcpu=0")
    usage.should eq({Rctl::Resource::Cputime => 3_i64, Rctl::Resource::Memoryuse => 4096_i64, Rctl::Resource::Pcpu => 0_i64})
    Rctl.parse_usage("").should be_empty
    Rctl.parse_rules("user:0:maxproc:deny=5,jail:a:nthr:log=9").map(&.to_s)
      .should eq(["user:0:maxproc:deny=5", "jail:a:nthr:log=9"])
    expect_raises(Rctl::ParseError) { Rctl.parse_usage("cputime") }
  end

  it "builds filters" do
    Rctl.filter(Rctl.jail("web")).should eq("jail:web")
    Rctl.filter(Rctl.jail("web"), :memoryuse).should eq("jail:web:memoryuse")
  end

  it "records limits in jail specs" do
    spec = FreeBSD::Jail.spec("web") do
      path "/"
      limit :memoryuse, "256m"
      limits do
        maxproc 10
        writebps "1m", action: :throttle
      end
    end
    spec.params.map(&.first).should eq(["name", "path"]) # not jail parameters
    spec.rules_for("web").map(&.to_s).should eq([
      "jail:web:memoryuse:deny=268435456",
      "jail:web:maxproc:deny=10",
      "jail:web:writebps:throttle=1048576",
    ])
  end

  it "fails cleanly without privilege or accounting" do
    {% if flag?(:freebsd) %}
      next if RCTL_ROOT
      if RCTL_AS_ROOT
        expect_raises(Rctl::NotEnabledError, /kern.racct.enable/) { Rctl.usage(Rctl.process) }
      elsif Rctl.enabled?
        expect_raises(Rctl::PermissionError) { Rctl.usage(Rctl.process) }
      else
        expect_raises(Rctl::NotEnabledError) { Rctl.usage(Rctl.process) }
      end
    {% else %}
      Rctl.enabled?.should be_false
      expect_raises(Rctl::UnsupportedPlatformError) { Rctl.rules }
    {% end %}
  end
end
