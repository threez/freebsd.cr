require "../spec_helper"
require "../privsep/spec_helper"
require "../../src/freebsd/services/accounts"
require "file_utils"

private alias AcSvc = FreeBSD::Services::Accounts
private alias AcApi = FreeBSD::Services::Accounts::Api

private KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGq3XxFfM1q8b8kq1x9o3m0p3qX2Z1sJ0r8t4x5Yw9uV alice@laptop"

private def accounts_client(policy : AcSvc::Policy) : AcApi::Client
  a, b = seqpacket_pair
  limits = FreeBSD::Privsep::Limits.new(error_budget: 1000, error_rate: 1000)
  FreeBSD::Privsep::Edge.new(b, peer: "main", local: "accounts", limits: limits, dispatcher: AcSvc::Server.new(policy)).start
  AcApi::Client.new(FreeBSD::Privsep::Edge.new(a, peer: "accounts", local: "main", limits: limits).start)
end

private def accounts_policy(prefix : String = "/jails", max_users : Int32 = 64, require_stopped : Bool = true, remove_home : Bool = false) : AcSvc::Policy
  AcSvc::Policy.new(root_prefixes: [prefix], user_names: /app[0-9]*/, group_names: /app[0-9]*/,
    uids: 2000..2999, gids: 2000..2999, homes: /\/home\/[a-z0-9]+/, shells: ["/bin/sh"],
    login_classes: ["default"], member_groups: ["www"], max_users: max_users,
    require_stopped: require_stopped, remove_home: remove_home)
end

{% if flag?(:freebsd) %}
  # Directories root owns and nobody else can write: /tmp is not one.
  private def with_accounts_tree(&)
    base = "/usr/local/cracc-#{Process.pid}-#{Random.rand(100_000)}"
    root = "#{base}/jails/web"
    Dir.mkdir_p("#{root}/etc")
    File.write("#{root}/etc/master.passwd", "root:*:0:0::0:0:Charlie &:/root:/bin/sh\n", perm: 0o600)
    File.write("#{root}/etc/group", "wheel:*:0:root\nwww:*:80:\n")
    begin
      yield base, root
    ensure
      FileUtils.rm_rf(base)
    end
  end
{% end %}

describe FreeBSD::Services::Accounts do
  describe AcSvc::Policy do
    it "validates the configuration" do
      expect_raises(ArgumentError) { AcSvc::Policy.new(root_prefixes: ["jails"]) }
      expect_raises(ArgumentError) { AcSvc::Policy.new(root_prefixes: ["/"]) }
      expect_raises(ArgumentError) { AcSvc::Policy.new(root_prefixes: ["/j"], uids: 0..10) }
      expect_raises(ArgumentError) { AcSvc::Policy.new(root_prefixes: ["/j"], uids: 100..65534) }
      expect_raises(ArgumentError) { AcSvc::Policy.new(root_prefixes: ["/j"], gids: 0..10) }
      expect_raises(ArgumentError) { AcSvc::Policy.new(root_prefixes: ["/j"], shells: ["sh"]) }
      expect_raises(ArgumentError) { AcSvc::Policy.new(root_prefixes: ["/j"], login_classes: ["a b"]) }
      expect_raises(ArgumentError) { AcSvc::Policy.new(root_prefixes: ["/j"], max_keys: -1) }
    end

    it "checks roots, names, ids, homes, shells and classes" do
      policy = accounts_policy
      policy.root!("/jails/web").should eq("/jails/web")
      ["/jails", "/other/web", "/jails/../x", "/jails/web/", ""].each do |bad|
        expect_raises(AcApi::Invalid) { policy.root!(bad) }.reason.should eq("root")
      end
      policy.user_name!("app1").should eq("app1")
      ["root", "app1x", "xapp", "app 1", ""].each { |bad| expect_raises(AcApi::Invalid) { policy.user_name!(bad) }.reason.should eq("name") }
      policy.uid!(2000).should eq(2000)
      [0, 1999, 3000, 65534, -1].each { |bad| expect_raises(AcApi::Denied) { policy.uid!(bad) }.reason.should eq("uid") }
      expect_raises(AcApi::Denied) { policy.gid!(0) }.reason.should eq("gid")
      policy.home!("/home/app1").should eq("/home/app1")
      ["/", "/home", "/home/../etc", "home/x", "/home/app1/"].each { |bad| expect_raises(AcApi::Invalid) { policy.home!(bad) } }
      expect_raises(AcApi::Denied) { policy.home!("/var/x") }.reason.should eq("home")
      policy.shell!("/bin/sh")
      expect_raises(AcApi::Denied) { policy.shell!("/bin/csh") }.reason.should eq("shell")
      policy.login_class!("")
      policy.login_class!("default")
      expect_raises(AcApi::Denied) { policy.login_class!("daemon") }.reason.should eq("login class")
      policy.member_group?("www", 80).should be_true
      policy.member_group?("app1", 2001).should be_true
      policy.member_group?("wheel", 0).should be_false
      expect_raises(AcApi::Invalid) { policy.plain_name!("a:b") }
      expect_raises(AcApi::Invalid) { policy.plain_name!("..") }
    end

    it "accepts plain ssh keys and nothing that could add options" do
      policy = accounts_policy
      policy.keys!([KEY]).should eq("#{KEY}\n")
      policy.keys!([] of String).should eq("")
      policy.keys!([KEY.sub(" alice@laptop", "")]).should_not be_empty
      ["command=\"rm -rf /\" #{KEY}", "#{KEY}\nssh-ed25519 AAAA x", "ssh-ed25519", "#{KEY}\r", " #{KEY}", "ssh-ed25519 not*base64"].each do |bad|
        expect_raises(AcApi::Invalid) { policy.keys!([bad]) }.reason.should eq("key")
      end
      expect_raises(AcApi::Denied) { policy.keys!([KEY.sub("ssh-ed25519", "ssh-rsa")]) }.reason.should eq("key type")
      expect_raises(AcApi::LimitExceeded) { policy.keys!([KEY] * 17) }.limit.should eq("keys")
    end
  end

  it_on_capsicum "denies everything when nothing is configured" do
    with_trap_capture do |_traps|
      client = accounts_client(AcSvc::Policy.new)
      expect_raises(AcApi::Denied) { client.add_group("/jails/web", "app", 2000) }.reason.should eq("unconfigured")
      expect_raises(AcApi::Denied) { client.accounts("/jails/web") }.reason.should eq("unconfigured")
      expect_raises(AcApi::Denied) { client.set_authorized_keys("/jails/web", "app", [KEY]) }.reason.should eq("unconfigured")
    end
  end

  it_on_capsicum "refuses bad requests before touching anything" do
    with_trap_capture do |_traps|
      client = accounts_client(accounts_policy)
      expect_raises(AcApi::Invalid) { client.add_group("/etc", "app1", 2000) }.reason.should eq("root")
      expect_raises(AcApi::Denied) { client.add_group("/jails/web", "app1", 0) }.reason.should eq("gid")
      expect_raises(AcApi::Denied) { client.add_user("/jails/web", "app1", 0, 2000, "/home/app1", "/bin/sh", "", [] of String, false) }.reason.should eq("uid")
      expect_raises(AcApi::Denied) { client.add_user("/jails/web", "app1", 2000, 2000, "/home/app1", "/bin/csh", "", [] of String, false) }.reason.should eq("shell")
      expect_raises(AcApi::Invalid) { client.add_user("/jails/web", "root", 2000, 2000, "/home/app1", "/bin/sh", "", [] of String, false) }.reason.should eq("name")
      expect_raises(AcApi::Denied) { client.delete_user("/jails/web", "app1", true) }.reason.should eq("remove home")
      expect_raises(AcApi::Invalid) { client.set_authorized_keys("/jails/web", "app1", ["command=\"x\" #{KEY}"]) }.reason.should eq("key")
    end
  end

  {% if flag?(:freebsd) %}
    it "adds, lists and removes users and groups and sets keys below a jail root" do
      next unless LibC.getuid == 0
      with_accounts_tree do |base, root|
        with_trap_capture do |_traps|
          client = accounts_client(accounts_policy("#{base}/jails", remove_home: true))
          client.add_group(root, "app1", 2001).should be_true
          client.add_group(root, "app1", 2001).should be_false
          expect_raises(AcApi::Exists) { client.add_group(root, "app2", 2001) }.what.should eq("gid")
          expect_raises(AcApi::Exists) { client.add_group(root, "app1", 2002) }.what.should eq("group")
          client.add_user(root, "app1", 2001, 2001, "/home/app1", "/bin/sh", "", ["www"], true).should be_true
          client.add_user(root, "app1", 2001, 2001, "/home/app1", "/bin/sh", "", ["www"], true).should be_false
          expect_raises(AcApi::Exists) { client.add_user(root, "app1", 2002, 2001, "/home/app1", "/bin/sh", "", ["www"], false) }
          expect_raises(AcApi::Denied) { client.add_user(root, "app2", 2002, 2001, "/home/app2", "/bin/sh", "", ["wheel"], false) }.reason.should eq("group")
          File.read("#{root}/etc/master.passwd").should contain("app1:*:2001:2001::0:0::/home/app1:/bin/sh")
          File.read("#{root}/etc/group").should contain("www:*:80:app1")
          File.info("#{root}/home/app1").owner_id.should eq("2001")
          client.accounts(root).map(&.name).should eq(["app1"])

          client.set_authorized_keys(root, "app1", [KEY]).should be_true
          client.set_authorized_keys(root, "app1", [KEY]).should be_false
          path = "#{root}/home/app1/.ssh/authorized_keys"
          File.read(path).should eq("#{KEY}\n")
          (File.info(path).permissions.value & 0o7777).should eq(0o600)
          File.info(path).owner_id.should eq("2001")
          (File.info("#{root}/home/app1/.ssh").permissions.value & 0o7777).should eq(0o700)

          client.add_member(root, "www", "app1").should be_false
          client.remove_member(root, "www", "app1").should be_true
          client.add_member(root, "www", "app1").should be_true
          expect_raises(AcApi::Denied) { client.add_member(root, "wheel", "app1") }.reason.should eq("group")
          expect_raises(AcApi::Denied) { client.add_member(root, "www", "root") }.reason.should eq("uid")

          expect_raises(AcApi::Denied) { client.delete_user(root, "root", false) }.reason.should eq("uid")
          expect_raises(AcApi::Denied) { client.delete_group(root, "wheel") }.reason.should eq("gid")
          client.delete_user(root, "app1", true).should be_true
          client.delete_user(root, "app1", true).should be_false
          Dir.exists?("#{root}/home/app1").should be_false
          client.delete_group(root, "app1").should be_true
          client.delete_group(root, "app1").should be_false
          File.read("#{root}/etc/master.passwd").should_not contain("app1")
        end
      end
    end

    it "limits the number of accounts and refuses a user with no home for keys" do
      next unless LibC.getuid == 0
      with_accounts_tree do |base, root|
        with_trap_capture do |_traps|
          client = accounts_client(accounts_policy("#{base}/jails", max_users: 1))
          client.add_group(root, "app1", 2001)
          client.add_user(root, "app1", 2001, 2001, "/home/app1", "/bin/sh", "", [] of String, false)
          expect_raises(AcApi::LimitExceeded) { client.add_user(root, "app2", 2002, 2001, "/home/app2", "/bin/sh", "", [] of String, false) }.limit.should eq("users")
          expect_raises(AcApi::Denied) { client.set_authorized_keys(root, "app1", [KEY]) }.reason.should eq("no home")
        end
      end
    end

    it "refuses links in etc, an untrusted root and a running jail" do
      next unless LibC.getuid == 0
      with_accounts_tree do |base, root|
        with_trap_capture do |_traps|
          client = accounts_client(accounts_policy("#{base}/jails"))
          # a link for a file libutil edits would send the edit to the host
          File.delete("#{root}/etc/group")
          File.symlink("/etc/group", "#{root}/etc/group")
          expect_raises(AcApi::Denied) { client.add_group(root, "app1", 2001) }.reason.should eq("link in etc")
          File.delete("#{root}/etc/group")
          File.write("#{root}/etc/group", "wheel:*:0:root\n")
          # etc itself a link
          FileUtils.mv("#{root}/etc", "#{root}/etc.real")
          File.symlink("/etc", "#{root}/etc")
          expect_raises(AcApi::Denied) { client.add_group(root, "app1", 2001) }.reason.should eq("etc is not a directory")
          File.delete("#{root}/etc")
          FileUtils.mv("#{root}/etc.real", "#{root}/etc")
          # a group-writable root
          File.chmod(root, 0o775)
          expect_raises(AcApi::Denied) { client.add_group(root, "app1", 2001) }.reason.should eq("untrusted path")
          File.chmod(root, 0o755)
          client.add_group(root, "app1", 2001).should be_true
        end
      end
    end

    it "does not edit the account files while a jail runs at the root" do
      next unless LibC.getuid == 0
      with_accounts_tree do |base, root|
        with_trap_capture do |_traps|
          jid = FreeBSD::Jail.set({"name" => "cracc#{Process.pid}", "path" => root, "persist" => true}, :create)
          begin
            expect_raises(AcApi::Denied) { accounts_client(accounts_policy("#{base}/jails")).add_group(root, "app1", 2001) }.reason.should eq("jail running")
            # keys do not depend on the jail being stopped; the policy can allow the edit
            accounts_client(accounts_policy("#{base}/jails", require_stopped: false)).add_group(root, "app1", 2001).should be_true
          ensure
            FreeBSD::Jail.find!(jid).remove
          end
        end
      end
    end
  {% end %}
end
