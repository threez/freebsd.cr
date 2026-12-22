require "../spec_helper"
require "../privsep/spec_helper"
require "../../src/freebsd/services/rc_service"
require "file_utils"

# Branch-level specs of the rc service: hostile service names against a
# permissive allow-list, the status protocol of `running`, failures of the
# script launch, and the output cut at exactly the limit. The examples that
# run scripts need root (a chroot) on FreeBSD and skip themselves otherwise.
private alias RcpSvc = FreeBSD::Services::RcService

private RCP_ROOT = {{ flag?(:freebsd) }} && LibC.getuid == 0

private def rcp_client(server : RcpSvc::Server) : RcpSvc::Api::Client
  a, b = seqpacket_pair
  FreeBSD::Privsep::Edge.new(b, peer: "main", local: "rc-service", dispatcher: server).start
  RcpSvc::Api::Client.new(FreeBSD::Privsep::Edge.new(a, peer: "rc-service", local: "main").start)
end

# A trusted root with /rescue/sh and the given rc scripts (name => body).
private def with_rc_root(scripts : Hash(String, String), &)
  root = File.tempname("rcp-svc")
  Dir.mkdir_p(File.join(root, "rescue"))
  Dir.mkdir_p(File.join(root, "etc/rc.d"))
  begin
    FileUtils.cp("/rescue/sh", File.join(root, "rescue/sh"))
    scripts.each do |name, body|
      path = File.join(root, "etc/rc.d", name)
      File.write(path, "#!/rescue/sh\n#{body}\n")
      File.chmod(path, 0o755)
    end
    yield root
  ensure
    FileUtils.rm_rf(root)
  end
end

describe "FreeBSD::Services::RcService (paths)" do
  it "reports success from the exit status" do
    RcpSvc::Outcome.new(0, "", false).success?.should be_true
    RcpSvc::Outcome.new(1, "", false).success?.should be_false
    RcpSvc::Outcome.new(137, "", true).success?.should be_false
  end

  it "matches patterns exactly: metacharacters are literal, a star never crosses odd characters" do
    RcpSvc::Allow.names?(["a.b*"], "a.bc").should be_true
    RcpSvc::Allow.names?(["a.b*"], "aXbc").should be_false
    RcpSvc::Allow.names?(["a+b"], "a+b").should be_true
    RcpSvc::Allow.names?(["a+b"], "aab").should be_false
    RcpSvc::Allow.names?(["php*"], "php").should be_true # the star may be empty
    RcpSvc::Allow.names?(["php*"], "php\n").should be_false
    RcpSvc::Allow.names?(["php*"], "php\0").should be_false
    RcpSvc::Allow.names?(["php*"], "php/x").should be_false
    RcpSvc::Allow.names?(["php*"], "php x").should be_false
    RcpSvc::Allow.names?(["*a*b*"], "xaxbx").should be_true
    RcpSvc::Allow.names?(["php*"], "").should be_false
    RcpSvc::Allow.names?([""], "").should be_true
    RcpSvc::Allow.names?(["a*", "b"], "b").should be_true
  end

  it_on_capsicum "refuses a limit that is not a concrete, configured name" do
    with_trap_capture do |_traps|
      client = rcp_client(RcpSvc::Server.new(services: ["php*", "nginx"], actions: ["status"]))
      expect_raises(RcpSvc::Api::NotCapable) { client.limit(FreeBSD::Privsep::NameList.new(["php*"])) } # a pattern is not a name
      expect_raises(RcpSvc::Api::NotCapable) { client.limit(FreeBSD::Privsep::NameList.new(["*"])) }
      expect_raises(RcpSvc::Api::NotCapable) { client.limit(FreeBSD::Privsep::NameList.new(["nginx", "../nginx"])) }
      client.limit(FreeBSD::Privsep::NameList.new(["nginx", "php-fpm"]))
      # a later limit cannot bring back what an earlier one dropped
      expect_raises(RcpSvc::Api::NotCapable) { client.limit(FreeBSD::Privsep::NameList.new(["php-fpm", "php8"])) }
      client.limit(FreeBSD::Privsep::NameList.new(["php-fpm"]))
      expect_raises(RcpSvc::Api::Denied) { client.status("nginx") }.what.should eq("service")
    end
  end

  it_on_capsicum "answers Invalid for names the allow-list passes but rc.d cannot have" do
    with_trap_capture do |_traps|
      # `*` lets through everything made of letters, digits and `_.+-`
      client = rcp_client(RcpSvc::Server.new(services: ["*"], actions: ["status"]))
      [".", "..", "...", "-", ""].each do |name|
        client.status(name)
        fail "#{name.inspect} must not run"
      rescue RcpSvc::Api::Invalid | RcpSvc::Api::NotFound | RcpSvc::Api::Denied
      end
      expect_raises(RcpSvc::Api::Invalid) { client.status("..") }
      expect_raises(RcpSvc::Api::Invalid) { client.running("..") }
      expect_raises(RcpSvc::Api::Denied) { client.status("a/b") }
      # the wire format ends a string at a NUL: the service sees "a", never "a\0b"
      expect_raises(RcpSvc::Api::NotFound) { client.status("a\0b") }.service.should eq("a")
      expect_raises(RcpSvc::Api::Denied) { client.status("a\nb") }
      expect_raises(RcpSvc::Api::Denied) { client.status("a" * 10 + " ") }
    end
  end

  it_on_capsicum "denies an action that is not on the list even for an allowed service, and force without the switch" do
    with_trap_capture do |_traps|
      client = rcp_client(RcpSvc::Server.new(services: ["cron"], actions: ["status", "restart"]))
      expect_raises(RcpSvc::Api::Denied) { client.stop("cron", false) }.name.should eq("stop")
      expect_raises(RcpSvc::Api::Denied) { client.reload("cron", false) }.name.should eq("reload")
      expect_raises(RcpSvc::Api::Denied) { client.restart("cron", true) }.what.should eq("force")
    end
  end

  it "answers running with the exit status of onestatus, and Failed for anything else" do
    pending!("requires root on FreeBSD") unless RCP_ROOT
    pending!("no /rescue/sh") unless File.exists?("/rescue/sh")
    scripts = {
      "up"     => "exit 0",
      "down"   => "exit 1",
      "weird"  => "exit 2",
      "killed" => "kill -9 $$",
      "chatty" => "echo 0123456789; exit 4",
      "exact"  => "printf 1234567890123456",
      "over"   => "printf 12345678901234567",
      "mixed"  => "printf 0123456789; printf 0123456789 >&2",
    }
    with_rc_root(scripts) do |root|
      with_trap_capture do |_traps|
        client = rcp_client(RcpSvc::Server.new(services: ["*"], actions: RcpSvc::Server::ACTIONS, force: true,
          root: root, trusted_root: true, max_output: 16))
        client.running("up").should be_true
        client.running("down").should be_false
        ex = expect_raises(RcpSvc::Api::Failed) { client.running("weird") }
        ex.reason.should eq("onestatus exited with status 2")
        expect_raises(RcpSvc::Api::Failed) { client.running("killed") }.reason.should eq("onestatus exited with status 137")
        # a non-zero exit is an answer, not an error
        outcome = client.status("chatty")
        outcome.exit_status.should eq(4)
        outcome.success?.should be_false
        # the cut is exactly at max_output (16): 16 bytes fit, 17 do not
        exact = client.start("exact", false)
        exact.truncated.should be_false
        exact.output.bytesize.should eq(16)
        over = client.start("over", false)
        over.truncated.should be_true
        over.output.bytesize.should eq(16)
        # each stream has its own budget
        mixed = client.start("mixed", false)
        mixed.truncated.should be_false
        mixed.output.bytesize.should eq(20)
      end
    end
  end

  it "answers Failed when the script cannot be started, without the path" do
    pending!("requires root on FreeBSD") unless RCP_ROOT
    name = "crnoexec#{Random.rand(100_000)}"
    path = "/etc/rc.d/#{name}"
    File.write(path, "#!/bin/sh\nexit 0\n")
    File.chmod(path, 0o644) # no execute bit
    begin
      with_trap_capture do |_traps|
        client = rcp_client(RcpSvc::Server.new(services: [name], actions: ["status", "start"]))
        ex = expect_raises(RcpSvc::Api::Failed) { client.status(name) }
        ex.reason.should_not be_empty
        expect_raises(RcpSvc::Api::Failed) { client.running(name) }
      end
    ensure
      File.delete?(path)
    end
  end
end
