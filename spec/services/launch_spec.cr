require "file_utils"
require "./fixtures/launch_support"
require "../../src/freebsd/services/cloud_init"
require "../../src/freebsd/services/rc_conf"
require "../../src/freebsd/services/rc_service"

# Starts cloud_init, rc_conf and rc_service for real: as processes of a
# `Sandbox.define` graph (built fixtures, `spec/services/fixtures`) and as
# `Privsep::Daemon`s on a temporary Unix socket. The rc service needs root for
# most scripts; here its handler is configured so that it needs none.

private def launch_clone(root : String) : Nil
  Dir.mkdir_p(File.join(root, "etc/ssh"))
  File.write(File.join(root, "etc/ssh/ssh_host_ed25519_key"), "k")
  File.write(File.join(root, "etc/ssh/ssh_host_ed25519_key.pub"), "p")
  File.write(File.join(root, "etc/ssh/sshd_config"), "c")
end

private def launch_daemon(api, factory, path : String) : FreeBSD::Privsep::Daemon
  FreeBSD::Privsep::Daemon.new(api, factory, socket: path, allow_uids: [LibC.getuid.to_i],
    log: IO::Memory.new).start
end

describe "services launched as Sandbox.define processes" do
  it_on_capsicum "cloud_init: a sandboxed process builds a seed and re-arms a clone" do
    launch_dir do |dir|
      launch_clone(File.join(dir, "clone"))
      status, out, err = launch_fixture("cloud_init_graph", {"CLONE_DIR" => File.join(dir, "clone")})
      status.exit_code.should eq(0), "exit #{status}: #{err}"
      out.should contain("iso bytes=")
      out.should contain("magic=CD001")
      out.should contain("plaintext: refused")
      out.should contain("hostid: denied hostid")
      out.should contain("rearm keys=/etc/ssh/ssh_host_ed25519_key,/etc/ssh/ssh_host_ed25519_key.pub firstboot=true")
      out.should contain("done")
      File.exists?(File.join(dir, "clone/etc/ssh/ssh_host_ed25519_key")).should be_false
      File.exists?(File.join(dir, "clone/etc/ssh/sshd_config")).should be_true
      err.should_not contain("PRIVILEGED PROCESS")
    end
  end

  it_on_capsicum "rc_conf: a sandboxed process edits the directory it was given, within its allow-lists" do
    launch_dir do |dir|
      etc = File.join(dir, "etc")
      Dir.mkdir_p(etc)
      File.write(File.join(etc, "rc.conf"), "hostname=\"launch\"\n")
      File.write(File.join(etc, "passwd"), "root:x\n")
      status, out, err = launch_fixture("rc_conf_graph", {"TARGET_ETC" => etc})
      status.exit_code.should eq(0), "exit #{status}: #{err}"
      out.should contain("hostname=launch")
      out.should contain("set=true")
      out.should contain("enabled=true")
      out.should contain("set-d=true")
      out.should contain("denied: variable kern_securelevel")
      out.should contain("file: denied /etc/passwd")
      out.should contain("limit: denied")
      out.should contain("widen: refused")
      out.should contain("done")
      File.read(File.join(etc, "rc.conf")).should eq("hostname=\"launch\"\nsshd_enable=\"YES\"\n")
      File.read(File.join(etc, "rc.conf.d/nginx")).should eq("nginx_enable=\"YES\"\n")
      File.read(File.join(etc, "passwd")).should eq("root:x\n")
    end
  end

  it_on_capsicum "rc_service: a `sandbox false` process answers within its allow-list and says so" do
    next unless File.exists?("/etc/rc.d/cron")
    status, out, err = launch_fixture("rc_service_graph", {} of String => String)
    status.exit_code.should eq(0), "exit #{status}: #{err}"
    out.should contain("start: denied action start")
    out.should contain("sshd: denied service sshd")
    out.should contain("missing: not found")
    out.should contain("status: exit=true output=true")
    out.should contain("limit: denied")
    out.should contain("widen: refused")
    out.should contain("done")
    err.should contain("sandbox[rc]: PRIVILEGED PROCESS: capability mode is OFF")
  end
end

describe "services launched through Privsep::Daemon" do
  it_on_capsicum "cloud_init: serves a seed and a re-arm on a Unix socket, one handler per client" do
    launch_dir do |dir|
      launch_clone(File.join(dir, "clone"))
      path = File.join(dir, "ci.sock")
      daemon = launch_daemon(FreeBSD::Services::CloudInit::Api,
        -> { FreeBSD::Services::CloudInit::Server.new(allow_seed: true, allow_rearm: true).as(FreeBSD::Services::CloudInit::Api::Handler) }, path)
      begin
        client = FreeBSD::Services::CloudInit::Api::Client.connect(path, server_uid: LibC.getuid)
        meta = FreeBSD::CloudInit::MetaData.new("iid-d", local_hostname: "vm-d")
        data = FreeBSD::CloudInit::UserData.new
        data.hostname = "vm-d"
        fd = client.build_seed(FreeBSD::Services::CloudInit::Records::Meta.from(meta),
          FreeBSD::Services::CloudInit::Records::UserData.from(data), nil)
        image = IO::Memory.new
        IO.copy(fd, image)
        fd.close
        String.new(image.to_slice[16 * 2048 + 1, 5]).should eq("CD001")
        denied = File.open(File.join(dir, "clone"))
        begin
          expect_raises(FreeBSD::Services::CloudInit::Api::Denied) { client.rearm(denied, true, true, true, true) }
        ensure
          denied.close
        end
        clone = File.open(File.join(dir, "clone"))
        result = client.rearm(clone, true, false, false, false)
        clone.close
        result.host_keys.size.should eq(2)
        File.exists?(File.join(dir, "clone/etc/ssh/ssh_host_ed25519_key")).should be_false
        client.close
      ensure
        daemon.stop
      end
    end
  end

  it_on_capsicum "rc_conf: serves descriptors of one directory, narrowed per connection" do
    launch_dir do |dir|
      etc = File.join(dir, "etc")
      Dir.mkdir_p(etc)
      File.write(File.join(etc, "rc.conf"), "hostname=\"d\"\n")
      etc_io = File.open(etc)
      path = File.join(dir, "rc.sock")
      daemon = launch_daemon(FreeBSD::Services::RcConf::Api, -> {
        FreeBSD::Services::RcConf::Server.new(etc_io, variables: ["*_enable", "hostname"],
          files: ["/etc/rc.conf"], write: true).as(FreeBSD::Services::RcConf::Api::Handler)
      }, path)
      begin
        first = FreeBSD::Services::RcConf::Api::Client.connect(path, server_uid: LibC.getuid)
        first.get("hostname", nil).should eq("d")
        first.set("cron_enable", "YES", nil, nil).should be_true
        first.limit_variables(FreeBSD::Privsep::NameList.new(["hostname"]))
        expect_raises(FreeBSD::Services::RcConf::Api::Denied) { first.set("cron_enable", "NO", nil, nil) }
        # Another connection has its own handler and its own limit.
        second = FreeBSD::Services::RcConf::Api::Client.connect(path, server_uid: LibC.getuid)
        second.set("cron_enable", "NO", nil, nil).should be_true
        expect_raises(FreeBSD::Services::RcConf::Api::Denied) { second.get("hostname", "/etc/passwd") }
        first.close
        second.close
      ensure
        daemon.stop
        etc_io.close
      end
    end
  end

  it_on_capsicum "rc_service: serves its allow-list and nothing else on a Unix socket" do
    next unless File.exists?("/etc/rc.d/cron")
    launch_dir do |dir|
      path = File.join(dir, "rcs.sock")
      daemon = launch_daemon(FreeBSD::Services::RcService::Api, -> {
        FreeBSD::Services::RcService::Server.new(services: ["cron"], actions: ["status"]).as(FreeBSD::Services::RcService::Api::Handler)
      }, path)
      begin
        client = FreeBSD::Services::RcService::Api::Client.connect(path, server_uid: LibC.getuid)
        outcome = client.status("cron")
        [0, 1].should contain(outcome.exit_status)
        expect_raises(FreeBSD::Services::RcService::Api::Denied) { client.start("cron", false) }
        expect_raises(FreeBSD::Services::RcService::Api::Denied) { client.status("sshd") }
        client.limit(FreeBSD::Privsep::NameList.new([] of String))
        expect_raises(FreeBSD::Services::RcService::Api::Denied) { client.status("cron") }
        # A benign refusal does not spend the error budget: many in a row keep working.
        150.times { expect_raises(FreeBSD::Services::RcService::Api::Denied) { client.status("cron") } }
        client.close
      ensure
        daemon.stop
      end
    end
  end
end
