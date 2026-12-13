require "./spec_helper"

# Root-only (CI, with kern.racct.enable=1). Rules use subjects that touch
# nothing else: an unused uid, a login class or jail named after this run,
# or a child process of the spec. Every rule is removed in an `ensure`.
describe "FreeBSD::Rctl (root)" do
  it "reads this process's usage" do
    pending!(RCTL_SKIP) unless RCTL_ROOT
    usage = FreeBSD::Rctl.process.usage
    usage[FreeBSD::Rctl::Resource::Memoryuse].should be > 0
    usage[FreeBSD::Rctl::Resource::Openfiles].should be > 2
    usage[FreeBSD::Rctl::Resource::Nthr].should be >= 1
    usage.has_key?(FreeBSD::Rctl::Resource::Wallclock).should be_true
    FreeBSD::Rctl.user(0).usage[FreeBSD::Rctl::Resource::Maxproc].should be > 1
  end

  it "adds, lists and removes rules" do
    pending!(RCTL_SKIP) unless RCTL_ROOT
    with_clean_rules(FreeBSD::Rctl.user(unused_uid)) do |user|
      user.rules.should be_empty
      rule = user.limit(:maxproc, 25)
      rule.to_s.should eq("#{user}:maxproc:deny=25")
      added = user.limit do
        memoryuse "64m", action: :log
        openfiles 100, per: :process
        readbps "1m", action: :throttle
      end
      added.size.should eq(3)

      user.rules.should contain(rule)
      user.rules.to_set.should eq(([rule] + added).to_set)
      FreeBSD::Rctl.rules.should contain(rule) # "::" lists everything
      FreeBSD::Rctl.rules("::maxproc").should contain(rule)
      user.rules(:memoryuse).map(&.to_s).should eq(["#{user}:memoryuse:log=67108864"])

      user.unlimit(:maxproc)
      user.rules.should_not contain(rule)
      user.rules.size.should eq(3)
      FreeBSD::Rctl.remove(added.first)
      user.rules.size.should eq(2)
      user.unlimit
      user.rules.should be_empty
    end
  end

  it "rolls back a block when the kernel rejects a rule" do
    pending!(RCTL_SKIP) unless RCTL_ROOT
    with_clean_rules(FreeBSD::Rctl.loginclass(test_loginclass("rollback"))) do |klass|
      expect_raises(FreeBSD::Rctl::Error) do
        klass.limit do
          maxproc 10
          memoryuse "1g", action: :throttle # throttle is only for rate resources
        end
      end
      klass.rules.should be_empty
    end
  end

  it "maps kernel errors" do
    pending!(RCTL_SKIP) unless RCTL_ROOT
    expect_raises(FreeBSD::Rctl::NotFoundError) { FreeBSD::Rctl.process(99_999_999).usage }
    expect_raises(FreeBSD::Rctl::ParseError) { FreeBSD::Rctl.add("user:0:maxproc:deny") }  # checked before the kernel
    expect_raises(FreeBSD::Rctl::InvalidRuleError) { FreeBSD::Rctl.remove("user:nobody") } # filters go as they are
    expect_raises(FreeBSD::Rctl::InvalidRuleError) { FreeBSD::Rctl.rules("bogus:x") }
  end

  it "limits a process and reports the rules that apply to it" do
    pending!(RCTL_SKIP) unless RCTL_ROOT
    child = Process.new("/bin/sleep", ["30"])
    begin
      proc = FreeBSD::Rctl.process(child.pid)
      proc.limit(:openfiles, 64)
      proc.limit(:cputime, 10.minutes, action: :sigxcpu)
      proc.rules.map(&.to_s).to_set.should eq(Set{"process:#{child.pid}:openfiles:deny=64", "process:#{child.pid}:cputime:sigxcpu=600"})
      proc.limits.map(&.to_s).should contain("process:#{child.pid}:openfiles:deny=64")
      proc.usage[FreeBSD::Rctl::Resource::Maxproc].should eq(1)
    ensure
      child.terminate rescue nil
      child.wait
    end
    # process rules go with the process
    expect_raises(FreeBSD::Rctl::NotFoundError) { FreeBSD::Rctl.rules("process:#{child.pid}") }
  end

  it "keeps rules for jails that do not exist yet" do
    pending!(RCTL_SKIP) unless RCTL_ROOT
    with_clean_rules(FreeBSD::Rctl.jail(test_jail_name("future"))) do |jail|
      jail.limit(:maxproc, 5)
      jail.rules.map(&.to_s).should eq(["#{jail}:maxproc:deny=5"])
    end
  end
end

describe "FreeBSD::Jail with rctl limits (root)" do
  it "applies spec limits from the first process and enforces them" do
    pending!(RCTL_SKIP) unless RCTL_ROOT
    name = test_jail_name("maxproc")
    spec = FreeBSD::Jail.spec(name) do
      path "/"
      ip4 :disable
      limit :maxproc, 1
      limits { memoryuse "1g", action: :log }
    end
    rules = FreeBSD::Rctl.jail(name).rules
    rules.should be_empty
    FreeBSD::Jail.with(spec) do |jail|
      jail.rctl.should eq(FreeBSD::Rctl.jail(name))
      jail.rctl.rules.map(&.to_s).to_set.should eq(Set{"jail:#{name}:maxproc:deny=1", "jail:#{name}:memoryuse:log=1073741824"})

      # one process fits; the shell cannot fork a second one
      output = IO::Memory.new
      status = jail.run("/bin/sh", ["-c", "/usr/bin/true; echo forked"], output: output, error: output)
      output.to_s.should_not contain("forked")
      status.success?.should be_false
    end
    FreeBSD::Rctl.jail(name).rules.should be_empty # Jail.with removed them
  end

  it "adds limits on update and reads a jail's usage" do
    pending!(RCTL_SKIP) unless RCTL_ROOT
    name = test_jail_name("usage")
    jail = FreeBSD::Jail.create(name) { path "/"; ip4 :disable }
    begin
      FreeBSD::Jail.update(name) { limit :nthr, 1000 }
      jail.rctl.rules.map(&.to_s).should eq(["jail:#{name}:nthr:deny=1000"])
      sleeper = jail.spawn("/bin/sleep", ["30"])
      begin
        jail.rctl.usage[FreeBSD::Rctl::Resource::Maxproc].should eq(1)
        # racctd samples resident memory about once a second
        deadline = Time.instant + 10.seconds
        until jail.rctl.usage[FreeBSD::Rctl::Resource::Memoryuse] > 0 || Time.instant > deadline
          sleep 250.milliseconds
        end
        jail.rctl.usage[FreeBSD::Rctl::Resource::Memoryuse].should be > 0
        FreeBSD::Rctl.limits(sleeper.pid).map(&.to_s).should contain("jail:#{name}:nthr:deny=1000")
      ensure
        sleeper.kill
      end
    ensure
      jail.remove
      FreeBSD::Rctl.jail(name).unlimit rescue nil
    end
  end

  it "removes its rules again when the jail cannot be created" do
    pending!(RCTL_SKIP) unless RCTL_ROOT
    name = test_jail_name("fail")
    expect_raises(FreeBSD::Jail::Error) do
      FreeBSD::Jail.create(name) do
        path "/nonexistent/crspec"
        limit :maxproc, 3
      end
    end
    FreeBSD::Rctl.jail(name).rules.should be_empty
  end
end
