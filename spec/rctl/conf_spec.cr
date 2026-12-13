require "./spec_helper"

describe "FreeBSD::Rctl rctl.conf and settings" do
  it "parses rctl.conf like rc.d/rctl" do
    rules = FreeBSD::Rctl.parse_conf(<<-CONF)
      # comment
        # indented comment

      jail:web:memoryuse:deny=512m
      u:root:maxproc:deny=100   trailing words are ignored
      loginclass:daemon:readbps:throttle=10m
      user:0:openfiles:log=1k/process
      CONF
    rules.map(&.to_s).should eq([
      "jail:web:memoryuse:deny=536870912",
      "user:0:maxproc:deny=100",
      "loginclass:daemon:readbps:throttle=10485760",
      "user:0:openfiles:log=1024/process",
    ])
  end

  it "names the line of a bad rule" do
    expect_raises(FreeBSD::Rctl::ParseError, "test.conf:2:") do
      FreeBSD::Rctl.parse_conf("jail:a:nthr:deny=5\njail:a:nthr\n", "test.conf")
    end
    expect_raises(FreeBSD::Rctl::ParseError, /no such user/) do
      FreeBSD::Rctl.parse_conf("user:no-such-user-crspec:maxproc:deny=1")
    end
  end

  it "reads rctl.conf files and writes them back" do
    path = File.tempname("rctl", ".conf")
    begin
      File.write(path, "jail:web:pcpu:deny=50\nuser:0:nthr:log=500/process\n")
      rules = FreeBSD::Rctl.read_conf(path)
      text = FreeBSD::Rctl.to_conf(rules)
      text.lines.first.should start_with("#")
      FreeBSD::Rctl.parse_conf(text).should eq(rules)
    ensure
      File.delete?(path)
    end
    expect_raises(File::NotFoundError) { FreeBSD::Rctl.read_conf("/nonexistent/rctl.conf") }
  end

  it "reads the kern.racct settings" do
    {% if flag?(:freebsd) %}
      settings = FreeBSD::Rctl.settings
      settings.hz.should be > 0
      settings.maxbufsize.should be > 4096
      settings.throttle_max.should be >= settings.throttle_min
      settings.throttle_max_time.should eq((settings.throttle_max.to_f / settings.hz).seconds)
    {% else %}
      expect_raises(FreeBSD::Rctl::UnsupportedPlatformError) { FreeBSD::Rctl.settings }
    {% end %}
  end

  it "collects setting changes" do
    config = FreeBSD::Rctl::Configuration.new
    config.throttle_pct 50
    config.log_rate_limit 100
    config.changes.should eq({"kern.racct.rctl.throttle_pct" => 50_u32, "kern.racct.rctl.log_rate_limit" => 100_u32})
    expect_raises(ArgumentError) { config.throttle_pct(-1) }
  end

  it "needs root to change settings" do
    {% if flag?(:freebsd) %}
      next if LibC.getuid == 0
      expect_raises(FreeBSD::Rctl::PermissionError) { FreeBSD::Rctl.configure { throttle_pct 50 } }
    {% end %}
  end
end
