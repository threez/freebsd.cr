require "../spec_helper"
require "../privsep/spec_helper"
require "../../src/freebsd/services/rc_conf"
require "file_utils"

private alias RcSvc = FreeBSD::Services::RcConf

private ALLOWED_VARS  = ["*_enable", "hostname", "ifconfig_*"]
private ALLOWED_FILES = ["/etc/rc.conf", "/etc/rc.conf.d/*", "/usr/local/etc/rc.conf.d/*"]

# Servers of the example running now: their duplicated directory descriptors
# are closed when the target goes (an open directory descriptor in the runner
# makes every later jail_attach fail).
private RCSVC_SERVERS = [] of RcSvc::Server

private def rcsvc_client(server : RcSvc::Server) : RcSvc::Api::Client
  RCSVC_SERVERS << server
  a, b = seqpacket_pair
  FreeBSD::Privsep::Edge.new(b, peer: "main", local: "rc-conf", dispatcher: server).start
  RcSvc::Api::Client.new(FreeBSD::Privsep::Edge.new(a, peer: "rc-conf", local: "main").start)
end

# A target tree with /etc and /usr/local/etc, the descriptors of both and a
# directory outside it that must never change.
private def rcsvc_target(& : String, String, IO::FileDescriptor, IO::FileDescriptor ->)
  base = File.join(Dir.tempdir, "rc-conf-svc-#{Random::Secure.hex(4)}")
  root = File.join(base, "target")
  outside = File.join(base, "outside")
  Dir.mkdir_p(File.join(root, "etc/defaults"))
  Dir.mkdir_p(File.join(root, "usr/local/etc"))
  Dir.mkdir_p(File.join(outside, "d"))
  File.write(File.join(root, "etc/defaults/rc.conf"), "sshd_enable=\"NO\"\nhostname=\"\"\nsecret_thing=\"x\"\n")
  File.write(File.join(root, "etc/rc.conf"), "hostname=\"old\"\n")
  File.write(File.join(root, "etc/passwd"), "root:x\n")
  File.write(File.join(outside, "target"), "OUTSIDE\n")
  etc = File.open(File.join(root, "etc"))
  local = File.open(File.join(root, "usr/local/etc"))
  begin
    yield root, outside, etc, local
  ensure
    RCSVC_SERVERS.each(&.close)
    RCSVC_SERVERS.clear
    etc.close
    local.close
    FileUtils.rm_rf(base)
  end
end

private def rcsvc_server(etc, local, max_value : Int32 = 4096) : RcSvc::Server
  RcSvc::Server.new(etc, local, variables: ALLOWED_VARS, files: ALLOWED_FILES, write: true, max_value: max_value)
end

describe "FreeBSD::Services::RcConf" do
  it "matches allow-list patterns" do
    RcSvc::Allow.names?(["*_enable"], "sshd_enable").should be_true
    RcSvc::Allow.names?(["*_enable"], "sshd_flags").should be_false
    RcSvc::Allow.names?(["*_enable"], "x; rm_enable").should be_false
    RcSvc::Allow.names?([] of String, "sshd_enable").should be_false
    RcSvc::Allow.names?(["a.b"], "aXb").should be_false
    RcSvc::Allow.files?(["/etc/rc.conf.d/*"], "/etc/rc.conf.d/sshd").should be_true
    RcSvc::Allow.files?(["/etc/rc.conf.d/*"], "/etc/rc.conf.d/a/b").should be_false
    RcSvc::Allow.files?(["/etc/rc.conf"], "/etc/rc.conf.d").should be_false
  end

  it_on_capsicum "reads, writes, deletes and loads through the descriptors" do
    with_trap_capture do |traps|
      rcsvc_target do |root, _outside, etc, local|
        client = rcsvc_client(rcsvc_server(etc, local))
        client.get("hostname", nil).should eq("old")
        client.get("sshd_enable", nil).should be_nil
        client.set("sshd_enable", "YES", nil, nil).should be_true
        client.set("sshd_enable", "YES", nil, nil).should be_false
        File.read(File.join(root, "etc/rc.conf")).should eq("hostname=\"old\"\nsshd_enable=\"YES\"\n")
        client.get("sshd_enable", "/etc/rc.conf").should eq("YES")

        client.set("nginx_enable", "YES", nil, "nginx").should be_true
        File.read(File.join(root, "etc/rc.conf.d/nginx")).should eq("nginx_enable=\"YES\"\n")
        (File.info(File.join(root, "etc/rc.conf.d/nginx")).permissions.value & 0o777).should eq(0o644)
        client.set("foo_enable", "YES", "/usr/local/etc/rc.conf.d/foo", nil).should be_true
        File.read(File.join(root, "usr/local/etc/rc.conf.d/foo")).should eq("foo_enable=\"YES\"\n")

        client.enabled("sshd").should be_true
        client.enabled("nginx").should be_true
        client.enabled("cron").should be_false
        vars = client.load(nil)
        vars["sshd_enable"].should eq("YES")
        vars["hostname"].should eq("old")
        vars.has_key?("secret_thing").should be_false # not on the variable list

        client.delete("sshd_enable", nil, nil).should be_true
        client.delete("sshd_enable", nil, nil).should be_false
        client.get("sshd_enable", nil).should be_nil
        traps.none?.should be_true
      end
    end
  end

  it_on_capsicum "quotes values, so a value is never shell syntax" do
    with_trap_capture do |_traps|
      rcsvc_target do |root, _outside, etc, local|
        client = rcsvc_client(rcsvc_server(etc, local))
        client.set("hostname", "$(touch /tmp/x)`id`\"; rm -rf /", nil, nil)
        File.read(File.join(root, "etc/rc.conf")).should eq("hostname=\"\\$(touch /tmp/x)\\`id\\`\\\"; rm -rf /\"\n")
        client.get("hostname", nil).should eq("$(touch /tmp/x)`id`\"; rm -rf /")
      end
    end
  end

  it_on_capsicum "allows nothing without configuration" do
    with_trap_capture do |_traps|
      rcsvc_target do |root, _outside, etc, local|
        client = rcsvc_client(RcSvc::Server.new(etc, local))
        before = File.read(File.join(root, "etc/rc.conf"))
        expect_raises(RcSvc::Api::Denied) { client.get("hostname", nil) }
        expect_raises(RcSvc::Api::Denied) { client.set("hostname", "x", nil, nil) }
        expect_raises(RcSvc::Api::Denied) { client.delete("hostname", nil, nil) }
        expect_raises(RcSvc::Api::Denied) { client.enabled("sshd") }
        client.load(nil).should be_empty
        File.read(File.join(root, "etc/rc.conf")).should eq(before)
      end
    end
  end

  it_on_capsicum "narrows variables and files with limit_*, never widens, and refuses names the configuration lacks" do
    with_trap_capture do |traps|
      rcsvc_target do |root, _outside, etc, local|
        client = rcsvc_client(rcsvc_server(etc, local))
        client.limit_variables(FreeBSD::Privsep::NameList.new(["hostname", "sshd_enable"]))
        client.limit_files(FreeBSD::Privsep::NameList.new(["/etc/rc.conf"]))
        client.set("sshd_enable", "YES", nil, nil).should be_true
        expect_raises(RcSvc::Api::Denied) { client.set("nginx_enable", "YES", nil, nil) }
        expect_raises(RcSvc::Api::Denied) { client.set("sshd_enable", "YES", "/etc/rc.conf.d/x", nil) }
        client.limit_variables(FreeBSD::Privsep::NameList.new(["hostname"]))
        expect_raises(RcSvc::Api::Denied) { client.set("sshd_enable", "NO", nil, nil) }
        client.load(nil).keys.should eq(["hostname"])
        # widening, or a name outside the configuration: refused, nothing changes
        expect_raises(RcSvc::Api::NotCapable) { client.limit_variables(FreeBSD::Privsep::NameList.new(["hostname", "sshd_enable"])) }
        expect_raises(RcSvc::Api::NotCapable) { client.limit_variables(FreeBSD::Privsep::NameList.new(["kern_securelevel"])) }
        expect_raises(RcSvc::Api::NotCapable) { client.limit_files(FreeBSD::Privsep::NameList.new(["/etc/passwd"])) }
        client.get("hostname", nil).should eq("old")
        client.limit_files(FreeBSD::Privsep::NameList.new([] of String))
        expect_raises(RcSvc::Api::Denied) { client.get("hostname", nil) }
        File.read(File.join(root, "etc/rc.conf")).should eq("hostname=\"old\"\nsshd_enable=\"YES\"\n")
        traps.none?.should be_true
      end
    end
  end

  it_on_capsicum "refuses variables and files that are not listed and changes nothing" do
    with_trap_capture do |_traps|
      rcsvc_target do |root, _outside, etc, local|
        client = rcsvc_client(rcsvc_server(etc, local))
        passwd = File.read(File.join(root, "etc/passwd"))
        rc_conf = File.read(File.join(root, "etc/rc.conf"))

        ex = expect_raises(RcSvc::Api::Denied) { client.set("kern_securelevel", "-1", nil, nil) }
        ex.what.should eq("variable")
        ex.name.should eq("kern_securelevel")
        ex = expect_raises(RcSvc::Api::Denied) { client.set("sshd_enable", "YES", "/etc/passwd", nil) }
        ex.what.should eq("file")
        ex.name.should eq("/etc/passwd")
        expect_raises(RcSvc::Api::Denied) { client.set("sshd_enable", "YES", "/etc/rc.conf.local", nil) }
        expect_raises(RcSvc::Api::Denied) { client.set("sshd_enable", "YES", "/boot/loader.conf", nil) }
        expect_raises(RcSvc::Api::Denied) { client.get("hostname", "/etc/master.passwd") }
        # not normalized: the listed path is the normalized one, the check is done on it
        client.set("sshd_enable", "YES", "//etc/./rc.conf", nil).should be_true

        File.read(File.join(root, "etc/passwd")).should eq(passwd)
        File.read(File.join(root, "etc/rc.conf")).should eq(rc_conf + "sshd_enable=\"YES\"\n")
        File.exists?(File.join(root, "etc/rc.conf.local")).should be_false
      end
    end
  end

  it_on_capsicum "refuses dot-dot, a file outside the two directories, bad names and long values" do
    with_trap_capture do |_traps|
      rcsvc_target do |root, outside, etc, local|
        client = rcsvc_client(rcsvc_server(etc, local, max_value: 16))
        expect_raises(RcSvc::Api::Invalid) { client.set("sshd_enable", "YES", "/etc/rc.conf.d/../../../outside/target", nil) }
        expect_raises(RcSvc::Api::Invalid) { client.set("sshd_enable", "YES", nil, "../x") }
        expect_raises(RcSvc::Api::Invalid) { client.set("sshd_enable", "YES", nil, "a b") }
        expect_raises(RcSvc::Api::Denied) { client.get("a\0b_enable", nil) }
        expect_raises(RcSvc::Api::Invalid) { client.set("hostname", "x" * 17, nil, nil) }
        File.read(File.join(outside, "target")).should eq("OUTSIDE\n")
        Dir.children(File.join(root, "etc")).sort!.should eq(["defaults", "passwd", "rc.conf"])
      end
    end
  end

  it_on_capsicum "does not follow a symlink out of the target" do
    with_trap_capture do |_traps|
      rcsvc_target do |root, outside, etc, local|
        client = rcsvc_client(rcsvc_server(etc, local))
        File.symlink(File.join(outside, "d"), File.join(root, "etc/rc.conf.d"))
        expect_raises(RcSvc::Api::Failed) { client.set("nginx_enable", "YES", nil, "nginx") }
        expect_raises(RcSvc::Api::Failed) { client.set("nginx_enable", "YES", "/etc/rc.conf.d/nginx", nil) }
        Dir.children(File.join(outside, "d")).should be_empty

        FileUtils.rm(File.join(root, "etc/rc.conf"))
        File.symlink(File.join(outside, "target"), File.join(root, "etc/rc.conf"))
        expect_raises(RcSvc::Api::Failed) { client.set("hostname", "pwned", nil, nil) }
        expect_raises(RcSvc::Api::Failed) { client.get("hostname", nil) }
        expect_raises(RcSvc::Api::Failed) { client.delete("hostname", nil, nil) }
        File.read(File.join(outside, "target")).should eq("OUTSIDE\n")
      end
    end
  end

  it_on_capsicum "a read-only handler cannot write and holds read-only descriptors" do
    with_trap_capture do |_traps|
      rcsvc_target do |root, _outside, etc, local|
        server = RcSvc::Server.new(etc, local, variables: ALLOWED_VARS, files: ALLOWED_FILES)
        client = rcsvc_client(server)
        client.get("hostname", nil).should eq("old")
        ex = expect_raises(RcSvc::Api::Denied) { client.set("hostname", "new", nil, nil) }
        ex.what.should eq("write")
        expect_raises(RcSvc::Api::Denied) { client.delete("hostname", nil, nil) }
        File.read(File.join(root, "etc/rc.conf")).should eq("hostname=\"old\"\n")
        # the caller's descriptors keep their rights
        FreeBSD::Capsicum::Capability::Rights.of(etc.fd).includes?(:write).should be_true
      end
    end
  end

  it_on_capsicum "works in capability mode and cannot open paths there" do
    rcsvc_target do |root, outside, etc, local|
      in_sandbox_child do
        a, b = seqpacket_pair
        FreeBSD::Capsicum.sandbox!
        FreeBSD::Privsep.on_trap { |event| raise "trap: #{event.inspect}" }
        # constructed after cap_enter, as the graph does
        server = rcsvc_server(etc, local)
        FreeBSD::Privsep::Edge.new(b, peer: "main", local: "rc-conf", dispatcher: server).start
        client = RcSvc::Api::Client.new(FreeBSD::Privsep::Edge.new(a, peer: "rc-conf", local: "main").start)

        ex = expect_raises(File::Error) { File.read(File.join(root, "etc/rc.conf")) }
        raise "unexpected: #{ex.message}" unless ex.message.to_s =~ /capability mode/i

        raise "get" unless client.get("hostname", nil) == "old"
        raise "set" unless client.set("nginx_enable", "YES", nil, "nginx")
        raise "set local" unless client.set("foo_enable", "YES", "/usr/local/etc/rc.conf.d/foo", nil)
        raise "enabled" unless client.enabled("nginx")
        raise "load" unless client.load("nginx")["nginx_enable"] == "YES"
        expect_raises(RcSvc::Api::Denied) { client.set("kern_securelevel", "3", nil, nil) }
        expect_raises(RcSvc::Api::Denied) { client.set("hostname", "x", "/etc/passwd", nil) }
      end
      File.read(File.join(root, "etc/rc.conf.d/nginx")).should eq("nginx_enable=\"YES\"\n")
      File.read(File.join(root, "usr/local/etc/rc.conf.d/foo")).should eq("foo_enable=\"YES\"\n")
      File.read(File.join(root, "etc/passwd")).should eq("root:x\n")
      File.read(File.join(outside, "target")).should eq("OUTSIDE\n")
    end
  end

  it "reads and writes below RC::Conf::Roots like below a root path" do
    rcsvc_target do |root, _outside, etc, local|
      roots = FreeBSD::RC::Conf::Roots.new(etc.fd, local.fd)
      FreeBSD::RC::Conf.set("a_enable", "YES", root: roots).should be_true
      FreeBSD::RC::Conf.set("a_enable", "YES", root: roots).should be_false
      FreeBSD::RC::Conf.get("a_enable", root: roots).should eq("YES")
      FreeBSD::RC::Conf.get("a_enable", root: root).should eq("YES")
      FreeBSD::RC::Conf.set("b_enable", "YES", root: roots, service: "b")
      FreeBSD::RC::Conf.enabled?("b", roots).should be_true
      FreeBSD::RC::Conf.delete("a_enable", root: roots).should be_true
      FreeBSD::RC::Conf.read("/etc/rc.conf.d/b", roots).should eq({"b_enable" => "YES"})
      FreeBSD::RC::Conf.read("/boot/loader.conf", roots).should be_empty
      expect_raises(FreeBSD::RC::InvalidNameError) { FreeBSD::RC::Conf.set("a_enable", "YES", "/boot/loader.conf", roots) }
    end
  end
end
