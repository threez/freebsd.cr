require "../spec_helper"
require "../privsep/spec_helper"
require "../../src/freebsd/services/rc_service"
require "file_utils"

private alias RcsSvc = FreeBSD::Services::RcService

private RCS_ROOT = {{ flag?(:freebsd) }} && LibC.getuid == 0

private def rcs_client(server : RcsSvc::Server) : RcsSvc::Api::Client
  a, b = seqpacket_pair
  FreeBSD::Privsep::Edge.new(b, peer: "main", local: "rc-service", dispatcher: server).start
  RcsSvc::Api::Client.new(FreeBSD::Privsep::Edge.new(a, peer: "rc-service", local: "main").start)
end

describe "FreeBSD::Services::RcService" do
  it "matches service name patterns" do
    RcsSvc::Allow.names?(["nginx", "php*"], "nginx").should be_true
    RcsSvc::Allow.names?(["nginx", "php*"], "php-fpm").should be_true
    RcsSvc::Allow.names?(["nginx", "php*"], "sshd").should be_false
    RcsSvc::Allow.names?(["*"], "../etc/rc.d/sshd").should be_false
    RcsSvc::Allow.names?(["*"], "a b").should be_false
    RcsSvc::Allow.names?([] of String, "nginx").should be_false
  end

  it "refuses unknown actions and an untrusted root at construction" do
    expect_raises(ArgumentError) { RcsSvc::Server.new(actions: ["status", "rcvar"]) }
    expect_raises(FreeBSD::RC::UntrustedRootError) { RcsSvc::Server.new(root: "/jails/web") }
    RcsSvc::Server.new(root: "/jails/web", trusted_root: true)
    RcsSvc::Server.new(root: "/")
  end

  it_on_capsicum "allows nothing without configuration" do
    with_trap_capture do |traps|
      client = rcs_client(RcsSvc::Server.new)
      ex = expect_raises(RcsSvc::Api::Denied) { client.status("cron") }
      ex.what.should eq("action")
      expect_raises(RcsSvc::Api::Denied) { client.start("cron", false) }
      expect_raises(RcsSvc::Api::Denied) { client.stop("cron", true) }
      expect_raises(RcsSvc::Api::Denied) { client.restart("cron", false) }
      expect_raises(RcsSvc::Api::Denied) { client.reload("cron", false) }
      expect_raises(RcsSvc::Api::Denied) { client.running("cron") }
      traps.none?.should be_true
    end
  end

  it_on_capsicum "refuses services, actions and force that are not allowed, before running anything" do
    with_trap_capture do |_traps|
      client = rcs_client(RcsSvc::Server.new(services: ["cron"], actions: ["status"]))
      ex = expect_raises(RcsSvc::Api::Denied) { client.start("cron", false) }
      ex.what.should eq("action")
      ex.name.should eq("start")
      ex = expect_raises(RcsSvc::Api::Denied) { client.status("sshd") }
      ex.what.should eq("service")
      ex.name.should eq("sshd")
      expect_raises(RcsSvc::Api::Denied) { client.status("../../tmp/evil") }
      expect_raises(RcsSvc::Api::Denied) { client.status("/etc/rc.d/cron") }
      expect_raises(RcsSvc::Api::Denied) { client.status("cron; id") }

      forced = rcs_client(RcsSvc::Server.new(services: ["cron"], actions: ["start"]))
      ex = expect_raises(RcsSvc::Api::Denied) { forced.start("cron", true) }
      ex.what.should eq("force")
    end
  end

  it_on_capsicum "narrows the services with limit, never widens, and refuses names the configuration lacks" do
    with_trap_capture do |traps|
      client = rcs_client(RcsSvc::Server.new(services: ["no-such-a", "no-such-b"], actions: ["status"]))
      expect_raises(RcsSvc::Api::NotFound) { client.status("no-such-b") }
      client.limit(FreeBSD::Privsep::NameList.new(["no-such-a"]))
      expect_raises(RcsSvc::Api::Denied) { client.status("no-such-b") }
      expect_raises(RcsSvc::Api::NotFound) { client.status("no-such-a") }
      expect_raises(RcsSvc::Api::NotCapable) { client.limit(FreeBSD::Privsep::NameList.new(["no-such-a", "no-such-b"])) }
      expect_raises(RcsSvc::Api::NotCapable) { client.limit(FreeBSD::Privsep::NameList.new(["sshd"])) }
      client.limit(FreeBSD::Privsep::NameList.new([] of String))
      expect_raises(RcsSvc::Api::Denied) { client.status("no-such-a") }
      traps.none?.should be_true
    end
  end

  it_on_capsicum "answers NotFound for an allowed name without a script" do
    with_trap_capture do |_traps|
      client = rcs_client(RcsSvc::Server.new(services: ["no-such-service-xyz"], actions: ["status", "start"]))
      expect_raises(RcsSvc::Api::NotFound) { client.status("no-such-service-xyz") }
      expect_raises(RcsSvc::Api::NotFound) { client.running("no-such-service-xyz") }
    end
  end

  it_on_capsicum "queries a real service the way RC::Service does" do
    next unless File.exists?("/etc/rc.d/cron")
    with_trap_capture do |_traps|
      client = rcs_client(RcsSvc::Server.new(services: ["cron"], actions: ["status"]))
      running = client.running("cron")
      running.should eq(FreeBSD::RC::Service.new("cron").running?)
      outcome = client.status("cron")
      [0, 1].should contain(outcome.exit_status)
      outcome.truncated.should be_false
      outcome.output.should_not be_empty
    end
  end

  it "keeps only max_output bytes of what a script prints" do
    next unless File.exists?("/etc/rc.d/cron")
    full = FreeBSD::RC::Service.new("cron").execute("rcvar")
    cut = FreeBSD::RC::Service.new("cron", max_output: 8).execute("rcvar")
    full.truncated?.should be_false
    cut.truncated?.should be_true
    cut.output.bytesize.should be <= 16
    full.output.should start_with(cut.output[0, 8])
  end

  it "runs scripts of a trusted root and cuts their output (root)" do
    pending!("requires root on FreeBSD") unless RCS_ROOT
    pending!("no /rescue/sh") unless File.exists?("/rescue/sh")
    root = File.tempname("rcs-svc")
    Dir.mkdir_p(File.join(root, "rescue"))
    Dir.mkdir_p(File.join(root, "etc/rc.d"))
    begin
      FileUtils.cp("/rescue/sh", File.join(root, "rescue/sh"))
      script = File.join(root, "etc/rc.d/probe")
      File.write(script, "#!/rescue/sh\necho \"arg=$1\"\n[ \"$1\" = onestatus ] && exit 1\n[ \"$1\" = stop ] && { echo 0123456789012345678901234567890123456789; exit 3; }\nexit 0\n")
      File.chmod(script, 0o755)
      with_trap_capture do |_traps|
        client = rcs_client(RcsSvc::Server.new(services: ["probe"], actions: RcsSvc::Server::ACTIONS, force: true,
          root: root, trusted_root: true, max_output: 16))
        client.start("probe", false).output.should eq("arg=start\n")
        client.restart("probe", true).output.should eq("arg=onerestart\n")
        client.running("probe").should be_false
        stopped = client.stop("probe", false)
        stopped.exit_status.should eq(3)
        stopped.truncated.should be_true
        stopped.output.bytesize.should be <= 16
      end
    ensure
      FileUtils.rm_rf(root)
    end
  end
end
