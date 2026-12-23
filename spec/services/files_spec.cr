require "../spec_helper"
require "../privsep/spec_helper"
require "../../src/freebsd/services/files"
require "digest/sha256"
require "file_utils"

private alias FlSvc = FreeBSD::Services::Files
private alias FlApi = FreeBSD::Services::Files::Api

private def files_client(policy : FlSvc::Policy) : FlApi::Client
  a, b = seqpacket_pair
  limits = FreeBSD::Privsep::Limits.new(error_budget: 1000, error_rate: 1000)
  FreeBSD::Privsep::Edge.new(b, peer: "main", local: "files", limits: limits, dispatcher: FlSvc::Server.new(policy)).start
  FlApi::Client.new(FreeBSD::Privsep::Edge.new(a, peer: "files", local: "main", limits: limits).start)
end

private def nginx_rule(path : Regex = /etc\/nginx\/[a-z0-9._-]+\.conf/, modes : Array(Int32) = [0o644],
                       owners : Array({Int32, Int32}) = [{0, 0}], max_size : Int32 = 1024,
                       create_parents : Bool = true) : FlSvc::Rule
  FlSvc::Rule.new(path, modes, owners, max_size, create_parents)
end

private def files_policy(prefix : String = "/jails", rules : Array(FlSvc::Rule) = [nginx_rule]) : FlSvc::Policy
  FlSvc::Policy.new([prefix], rules)
end

{% if flag?(:freebsd) %}
  # Directories root owns and nobody else can write: /tmp is not one.
  private def with_files_tree(&)
    base = "/usr/local/crfiles-#{Process.pid}-#{Random.rand(100_000)}"
    Dir.mkdir_p(File.join(base, "jails/web"))
    begin
      yield base
    ensure
      FileUtils.rm_rf(base)
    end
  end
{% end %}

describe FreeBSD::Services::Files do
  describe FlSvc::Policy do
    it "validates the configuration" do
      expect_raises(ArgumentError) { FlSvc::Policy.new(["jails"], [nginx_rule]) }
      expect_raises(ArgumentError) { FlSvc::Policy.new(["/"], [nginx_rule]) }
      expect_raises(ArgumentError) { FlSvc::Policy.new(["/jails/../x"], [nginx_rule]) }
      expect_raises(ArgumentError) { FlSvc::Policy.new(["/jails"], [nginx_rule(modes: [] of Int32)]) }
      expect_raises(ArgumentError) { FlSvc::Policy.new(["/jails"], [nginx_rule(modes: [0o4755])]) }
      expect_raises(ArgumentError) { FlSvc::Policy.new(["/jails"], [nginx_rule(owners: [] of {Int32, Int32})]) }
      expect_raises(ArgumentError) { FlSvc::Policy.new(["/jails"], [nginx_rule(owners: [{-1, 0}])]) }
      expect_raises(ArgumentError) { FlSvc::Policy.new(["/jails"], [nginx_rule(max_size: 2_000_000)]) }
    end

    it "accepts roots strictly below a prefix and plain relative paths" do
      policy = files_policy
      policy.root!("/jails/web").should eq("/jails/web")
      ["/jails", "/jails/", "/other/web", "/jails/../etc", "/jails/web/", "jails/web", "/jails//web", "/jails/we b", ""].each do |bad|
        expect_raises(FlApi::Invalid) { policy.root!(bad) }.reason.should eq("root")
      end
      policy.path!("etc/nginx/a.conf").should eq("etc/nginx/a.conf")
      ["/etc/a.conf", "etc/../a.conf", "etc//a.conf", "etc/a.conf/", "./etc", "", "etc/a conf", "etc/a\nconf"].each do |bad|
        expect_raises(FlApi::Invalid) { policy.path!(bad) }.reason.should eq("path")
      end
    end

    it "matches rules entirely and checks mode, owner and size" do
      policy = files_policy
      policy.check!("etc/nginx/site.conf", 10, 0o644, 0, 0)
      expect_raises(FlApi::Denied) { policy.check!("etc/nginx/site.conf.bak", 10, 0o644, 0, 0) }.reason.should eq("path")
      expect_raises(FlApi::Denied) { policy.check!("x/etc/nginx/site.conf", 10, 0o644, 0, 0) }.reason.should eq("path")
      expect_raises(FlApi::Denied) { policy.check!("etc/nginx/a.conf", 10, 0o600, 0, 0) }.reason.should eq("mode")
      expect_raises(FlApi::Invalid) { policy.check!("etc/nginx/a.conf", 10, 0o4644, 0, 0) }.reason.should eq("mode")
      expect_raises(FlApi::Invalid) { policy.check!("etc/nginx/a.conf", 10, -1, 0, 0) }.reason.should eq("mode")
      expect_raises(FlApi::Denied) { policy.check!("etc/nginx/a.conf", 10, 0o644, 1001, 0) }.reason.should eq("owner")
      expect_raises(FlApi::Denied) { policy.check!("etc/nginx/a.conf", 10, 0o644, 0, 1001) }.reason.should eq("owner")
      expect_raises(FlApi::LimitExceeded) { policy.check!("etc/nginx/a.conf", 1025, 0o644, 0, 0) }.limit.should eq("size")
      policy.check!("etc/nginx/a.conf", 1024, 0o644, 0, 0).max_size.should eq(1024)
    end

    it "uses the first rule that matches" do
      policy = files_policy("/jails", [nginx_rule(max_size: 5), nginx_rule(path: /etc\/nginx\/big\.conf/, max_size: 500)])
      policy.rule!("etc/nginx/big.conf").max_size.should eq(5) # the first rule matches first
    end
  end

  it_on_capsicum "denies everything when nothing is configured" do
    with_trap_capture do |_traps|
      client = files_client(FlSvc::Policy.new)
      expect_raises(FlApi::Denied) { client.install("/jails/web", "etc/x.conf", Bytes.empty, 0o644, 0, 0) }.reason.should eq("unconfigured")
      expect_raises(FlApi::Denied) { client.remove("/jails/web", "etc/x.conf") }.reason.should eq("unconfigured")
      expect_raises(FlApi::Denied) { client.digest("/jails/web", "etc/x.conf") }.reason.should eq("unconfigured")
    end
  end

  it_on_capsicum "refuses bad requests before touching anything" do
    with_trap_capture do |_traps|
      client = files_client(files_policy)
      body = "x".to_slice
      expect_raises(FlApi::Invalid) { client.install("/etc", "etc/nginx/a.conf", body, 0o644, 0, 0) }.reason.should eq("root")
      expect_raises(FlApi::Invalid) { client.install("/jails/web", "../a.conf", body, 0o644, 0, 0) }.reason.should eq("path")
      expect_raises(FlApi::Denied) { client.install("/jails/web", "etc/passwd", body, 0o644, 0, 0) }.reason.should eq("path")
      expect_raises(FlApi::Denied) { client.install("/jails/web", "etc/nginx/a.conf", body, 0o666, 0, 0) }.reason.should eq("mode")
      expect_raises(FlApi::LimitExceeded) { client.install("/jails/web", "etc/nginx/a.conf", Bytes.new(2000), 0o644, 0, 0) }
      expect_raises(FlApi::Denied) { client.remove("/jails/web", "etc/passwd") }.reason.should eq("path")
      expect_raises(FlApi::Invalid) { client.digest("/jails/web", "etc/nginx/a.conf/") }.reason.should eq("path")
    end
  end

  {% if flag?(:freebsd) %}
    it "installs, replaces, digests and removes files below a jail root" do
      next unless LibC.getuid == 0
      with_files_tree do |base|
        root = "#{base}/jails/web"
        with_trap_capture do |_traps|
          client = files_client(files_policy("#{base}/jails"))
          body = "worker_processes 1;\n".to_slice
          client.digest(root, "etc/nginx/a.conf").should be_nil
          client.install(root, "etc/nginx/a.conf", body, 0o644, 0, 0).should be_true
          File.read("#{root}/etc/nginx/a.conf").should eq("worker_processes 1;\n")
          (File.info("#{root}/etc/nginx/a.conf").permissions.value & 0o7777).should eq(0o644)
          client.digest(root, "etc/nginx/a.conf").should eq(Digest::SHA256.hexdigest("worker_processes 1;\n"))
          client.install(root, "etc/nginx/a.conf", body, 0o644, 0, 0).should be_false # same content, mode, owner
          client.install(root, "etc/nginx/a.conf", "changed\n".to_slice, 0o644, 0, 0).should be_true
          File.read("#{root}/etc/nginx/a.conf").should eq("changed\n")
          Dir.children("#{root}/etc/nginx").should eq(["a.conf"]) # no temporary file left
          client.remove(root, "etc/nginx/a.conf").should be_true
          client.remove(root, "etc/nginx/a.conf").should be_false
          File.exists?("#{root}/etc/nginx/a.conf").should be_false
        end
      end
    end

    it "does not follow symlinks, remove directories or write through the jail's links" do
      next unless LibC.getuid == 0
      with_files_tree do |base|
        root = "#{base}/jails/web"
        outside = "#{base}/outside"
        Dir.mkdir_p(outside)
        File.write("#{outside}/a.conf", "host file")
        with_trap_capture do |_traps|
          client = files_client(files_policy("#{base}/jails"))
          body = "x\n".to_slice
          Dir.mkdir_p("#{root}/etc")
          File.symlink(outside, "#{root}/etc/nginx") # a directory link inside the jail
          expect_raises(FlApi::Denied) { client.install(root, "etc/nginx/a.conf", body, 0o644, 0, 0) }
          File.read("#{outside}/a.conf").should eq("host file")
          File.delete("#{root}/etc/nginx")
          Dir.mkdir_p("#{root}/etc/nginx")
          File.symlink("#{outside}/a.conf", "#{root}/etc/nginx/b.conf") # a file link
          expect_raises(FlApi::Denied) { client.install(root, "etc/nginx/b.conf", body, 0o644, 0, 0) }
          expect_raises(FlApi::Denied) { client.remove(root, "etc/nginx/b.conf") }.reason.should eq("not a regular file")
          File.read("#{outside}/a.conf").should eq("host file")
          Dir.mkdir("#{root}/etc/nginx/dir.conf")
          expect_raises(FlApi::Denied) { client.remove(root, "etc/nginx/dir.conf") }
          Dir.exists?("#{root}/etc/nginx/dir.conf").should be_true
          expect_raises(FlApi::Denied) { client.digest(root, "etc/nginx/b.conf") }
        end
      end
    end

    it "refuses a jail root below a directory others can write" do
      next unless LibC.getuid == 0
      with_files_tree do |base|
        File.chmod("#{base}/jails", 0o777)
        with_trap_capture do |_traps|
          client = files_client(files_policy("#{base}/jails"))
          expect_raises(FlApi::Denied) { client.install("#{base}/jails/web", "etc/nginx/a.conf", "x".to_slice, 0o644, 0, 0) }.reason.should eq("untrusted path")
          File.chmod("#{base}/jails", 0o755)
          File.chmod("#{base}/jails/web", 0o775)
          expect_raises(FlApi::Denied) { client.digest("#{base}/jails/web", "etc/nginx/a.conf") }.reason.should eq("untrusted path")
        end
      end
    end

    it "sets the owner and does not create parents unless the rule says so" do
      next unless LibC.getuid == 0
      with_files_tree do |base|
        root = "#{base}/jails/web"
        rule = nginx_rule(owners: [{0, 0}, {65534, 65534}], create_parents: false)
        with_trap_capture do |_traps|
          client = files_client(files_policy("#{base}/jails", [rule]))
          expect_raises(FlApi::Failed) { client.install(root, "etc/nginx/a.conf", "x".to_slice, 0o644, 0, 0) }
          Dir.mkdir_p("#{root}/etc/nginx")
          client.install(root, "etc/nginx/a.conf", "x".to_slice, 0o644, 65534, 65534).should be_true
          File.info("#{root}/etc/nginx/a.conf").owner_id.should eq("65534")
          client.install(root, "etc/nginx/a.conf", "x".to_slice, 0o644, 65534, 65534).should be_false
          client.install(root, "etc/nginx/a.conf", "x".to_slice, 0o644, 0, 0).should be_true # owner differs
          File.info("#{root}/etc/nginx/a.conf").owner_id.should eq("0")
        end
      end
    end
  {% end %}
end
