require "./spec_helper"

# Keeps every rule of the system across the block: `replace: true` and
# `clear` act on the whole database.
private def preserving_rules(&)
  saved = FreeBSD::Rctl.rules
  begin
    yield
  ensure
    FreeBSD::Rctl.clear rescue nil
    saved.each { |rule| FreeBSD::Rctl.add(rule) rescue nil }
  end
end

private def with_conf(text : String, &)
  path = File.tempname("rctl", ".conf")
  File.write(path, text)
  begin
    yield path
  ensure
    File.delete?(path)
  end
end

describe "FreeBSD::Rctl rctl.conf and settings (root)" do
  it "loads rctl.conf rules, all or nothing" do
    pending!(RCTL_SKIP) unless RCTL_ROOT
    klass = FreeBSD::Rctl.loginclass(test_loginclass("conf"))
    with_clean_rules(klass) do
      with_conf("# test\n#{klass}:maxproc:deny=40\n#{klass}:memoryuse:log=1g\n") do |path|
        added = FreeBSD::Rctl.load_conf(path)
        added.map(&.to_s).should eq(["#{klass}:maxproc:deny=40", "#{klass}:memoryuse:log=1073741824"])
        klass.rules.to_set.should eq(added.to_set)
      end
      klass.unlimit
      with_conf("#{klass}:maxproc:deny=40\n#{klass}:memoryuse:throttle=1g\n") do |path|
        expect_raises(FreeBSD::Rctl::Error) { FreeBSD::Rctl.load_conf(path) }
      end
      klass.rules.should be_empty
    end
  end

  it "replaces the whole database and restores it when loading fails" do
    pending!(RCTL_SKIP) unless RCTL_ROOT
    klass = test_loginclass("replace")
    preserving_rules do
      old = FreeBSD::Rctl.add("loginclass:#{klass}:nthr:deny=77")
      with_conf("loginclass:#{klass}:maxproc:deny=7\n") do |path|
        FreeBSD::Rctl.load_conf(path, replace: true)
        FreeBSD::Rctl.rules.map(&.to_s).should eq(["loginclass:#{klass}:maxproc:deny=7"])
      end
      FreeBSD::Rctl.clear
      FreeBSD::Rctl.add(old)
      with_conf("loginclass:#{klass}:maxproc:deny=7\nloginclass:#{klass}:nthr:throttle=1\n") do |path|
        expect_raises(FreeBSD::Rctl::Error) { FreeBSD::Rctl.load_conf(path, replace: true) }
      end
      FreeBSD::Rctl.rules.should eq([old])

      FreeBSD::Rctl.to_conf.should contain(old.to_s)
      FreeBSD::Rctl.clear
      FreeBSD::Rctl.rules.should be_empty
    end
  end

  it "changes settings and puts them back" do
    pending!(RCTL_SKIP) unless RCTL_ROOT
    before = FreeBSD::Rctl.settings
    begin
      after = FreeBSD::Rctl.configure do
        throttle_pct 50
        log_rate_limit 99
        throttle_max 1.second
      end
      after.throttle_pct.should eq(50)
      after.log_rate_limit.should eq(99)
      after.throttle_max.should eq(after.hz)
      FreeBSD::Rctl.settings.should eq(after)
    ensure
      FreeBSD::Rctl.configure do
        throttle_pct before.throttle_pct
        log_rate_limit before.log_rate_limit
        throttle_max before.throttle_max
      end
    end
    FreeBSD::Rctl.settings.should eq(before)
  end
end
