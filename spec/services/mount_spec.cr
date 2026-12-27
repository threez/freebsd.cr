require "../spec_helper"
require "../privsep/spec_helper"
require "../../src/freebsd/services/mount"
require "file_utils"

private alias MtSvc = FreeBSD::Services::Mount
private alias MtApi = FreeBSD::Services::Mount::Api

private def mount_client(policy : MtSvc::Policy) : MtApi::Client
  a, b = seqpacket_pair
  limits = FreeBSD::Privsep::Limits.new(error_budget: 1000, error_rate: 1000)
  FreeBSD::Privsep::Edge.new(b, peer: "main", local: "mount", limits: limits, dispatcher: MtSvc::Server.new(policy)).start
  MtApi::Client.new(FreeBSD::Privsep::Edge.new(a, peer: "mount", local: "main", limits: limits).start)
end

private ALL_TYPES = %w[nullfs linprocfs linsysfs devfs fdescfs tmpfs]

private def mount_policy(**options) : MtSvc::Policy
  defaults = {source_prefixes: ["/tank/shares"], target_prefixes: ["/jails"], types: ALL_TYPES, max_mounts: 3, linux: true}
  MtSvc::Policy.new(**defaults.merge(options))
end

{% if flag?(:freebsd) %}
  # Directories root owns and nobody else can write: /tmp is not one.
  private def with_mount_tree(&)
    base = "/usr/local/crmount-#{Process.pid}-#{Random.rand(100_000)}"
    Dir.mkdir_p(File.join(base, "src/data"))
    Dir.mkdir_p(File.join(base, "jails/web/mnt"))
    Dir.mkdir_p(File.join(base, "jails/web/second"))
    File.write(File.join(base, "src/data/hello"), "hi")
    begin
      yield base
    ensure
      FreeBSD::Services::Mount::Server.new(MtSvc::Policy.new(source_prefixes: ["#{base}/src"], target_prefixes: ["#{base}/jails"], types: ALL_TYPES)).unmount_all("#{base}/jails") rescue nil
      FileUtils.rm_rf(base)
    end
  end

  private def tree_policy(base : String, **options) : MtSvc::Policy
    defaults = {source_prefixes: ["#{base}/src"], target_prefixes: ["#{base}/jails"], types: ALL_TYPES, max_mounts: 20, linux: true}
    MtSvc::Policy.new(**defaults.merge(options))
  end
{% end %}

describe FreeBSD::Services::Mount do
  describe MtSvc::Policy do
    it "validates the configuration" do
      expect_raises(ArgumentError) { MtSvc::Policy.new(target_prefixes: ["jails"]) }
      expect_raises(ArgumentError) { MtSvc::Policy.new(target_prefixes: ["/"]) }
      expect_raises(ArgumentError) { MtSvc::Policy.new(target_prefixes: ["/jails/"]) }
      expect_raises(ArgumentError) { MtSvc::Policy.new(source_prefixes: ["/a/../b"]) }
      expect_raises(ArgumentError) { MtSvc::Policy.new(target_prefixes: ["/jails"], max_mounts: -1) }
      expect_raises(ArgumentError) { MtSvc::Policy.new(target_prefixes: ["/jails"], types: ["ext2fs"]) }
      expect_raises(ArgumentError) { MtSvc::Policy.new(target_prefixes: ["/jails"], shm_size: "lots") }
      expect_raises(ArgumentError) { MtSvc::Policy.new(target_prefixes: ["/jails"], types: ["nullfs"], linux: true) }
    end

    it "accepts only clean absolute paths" do
      ["/jails/web", "/a", "/jails/web-1/data.d", "/"].each { |path| MtSvc::Policy.clean?(path).should be_true }
      ["", "jails", "/jails/", "/jails//web", "/jails/./web", "/jails/../etc", "/jails/we b", "/jails/we\nb",
       "/jails/w\0b", "/jails/w;b", "/jails/w$b", "/jails/#{"a" * 1100}"].each do |path|
        MtSvc::Policy.clean?(path).should be_false
      end
    end

    it "wants targets and sources strictly below their prefixes, by component" do
      policy = mount_policy
      policy.target!("/jails/web/data").should eq("/jails/web/data")
      expect_raises(MtApi::Invalid) { policy.target!("/jails") }
      expect_raises(MtApi::Invalid) { policy.target!("/jailsx/web") }
      expect_raises(MtApi::Invalid) { policy.target!("/etc") }
      expect_raises(MtApi::Invalid) { policy.target!("/jails/../etc") }
      policy.source!("/tank/shares/web").should eq("/tank/shares/web")
      expect_raises(MtApi::Invalid) { policy.source!("/tank/shares") }
      expect_raises(MtApi::Invalid) { policy.source!("/tank/shares-secret/x") }
      expect_raises(MtApi::Invalid) { policy.source!("/etc") }
      policy.under!("/jails").should eq("/jails")
      policy.under!("/jails/web").should eq("/jails/web")
      expect_raises(MtApi::Invalid) { policy.under!("/") }
      expect_raises(MtApi::Invalid) { policy.under!("/jailsx") }
    end

    it "denies everything without a target prefix" do
      policy = MtSvc::Policy.new
      expect_raises(MtApi::Denied) { policy.target!("/jails/web") }.reason.should eq("unconfigured")
      expect_raises(MtApi::Denied) { policy.under!("/jails") }.reason.should eq("unconfigured")
      policy.configured?.should be_false
    end

    it "owns a mount only when its type, place and source all fit" do
      policy = mount_policy(types: ["nullfs", "tmpfs"], linux: false)
      policy.owns?("/jails/web/data", "nullfs", "/tank/shares/web").should be_true
      policy.owns?("/jails/web/tmp", "tmpfs", "tmpfs").should be_true
      policy.owns?("/jails/web/data", "nullfs", "/etc").should be_false # a source the policy would refuse
      policy.owns?("/jails/web/data", "nullfs", "/tank/shares-x/web").should be_false
      policy.owns?("/mnt/data", "nullfs", "/tank/shares/web").should be_false   # outside the targets
      policy.owns?("/jails", "tmpfs", "tmpfs").should be_false                  # the prefix itself
      policy.owns?("/jails/web/proc", "linprocfs", "linprocfs").should be_false # a type that is off
      policy.owns?("/jails/web/x", "zfs", "tank/x").should be_false
    end

    it "lists the linuxulator set in mount order below the jail root" do
      mount_policy.linux_targets("/jails/web").map { |type, path| "#{type} #{path}" }.should eq([
        "linprocfs /jails/web/compat/linux/proc", "linsysfs /jails/web/compat/linux/sys",
        "devfs /jails/web/compat/linux/dev", "fdescfs /jails/web/compat/linux/dev/fd",
        "tmpfs /jails/web/compat/linux/dev/shm",
      ])
    end
  end

  it_on_capsicum "denies everything without a target prefix" do
    with_trap_capture do |_traps|
      client = mount_client(MtSvc::Policy.new)
      expect_raises(MtApi::Denied) { client.nullfs("/a/b", "/c/d", false) }.reason.should eq("nullfs")
      expect_raises(MtApi::Denied) { client.linux("/jails/web") }.reason.should eq("linux")
      expect_raises(MtApi::Denied) { client.unmount("/jails/web") }.reason.should eq("unconfigured")
      expect_raises(MtApi::Denied) { client.unmount_all("/jails") }.reason.should eq("unconfigured")
      expect_raises(MtApi::Denied) { client.mounts("/jails") }.reason.should eq("unconfigured")
    end
  end

  it_on_capsicum "turns the features off that the policy does not allow" do
    with_trap_capture do |_traps|
      client = mount_client(mount_policy(types: ["tmpfs"], linux: false))
      expect_raises(MtApi::Denied) { client.nullfs("/tank/shares/a", "/jails/web/a", false) }.reason.should eq("nullfs")
      expect_raises(MtApi::Denied) { client.linux("/jails/web") }.reason.should eq("linux")
    end
  end

  it_on_capsicum "refuses malformed and out-of-policy paths before touching the file system" do
    with_trap_capture do |_traps|
      client = mount_client(mount_policy)
      expect_raises(MtApi::Invalid) { client.nullfs("/etc", "/jails/web/a", false) }.reason.should eq("source")
      expect_raises(MtApi::Invalid) { client.nullfs("/tank/shares/a", "/etc", false) }.reason.should eq("target")
      expect_raises(MtApi::Invalid) { client.nullfs("/tank/shares/../../etc", "/jails/web/a", false) }.reason.should eq("source")
      expect_raises(MtApi::Invalid) { client.nullfs("/tank/shares/a", "/jails/web/../../etc", false) }.reason.should eq("target")
      expect_raises(MtApi::Invalid) { client.linux("/etc") }.reason.should eq("target")
      expect_raises(MtApi::Invalid) { client.unmount("/") }.reason.should eq("target")
      expect_raises(MtApi::Invalid) { client.unmount_all("/jailsx") }.reason.should eq("under")
      expect_raises(MtApi::Invalid) { client.mounts("relative") }.reason.should eq("under")
    end
  end

  {% if flag?(:freebsd) %}
    it "mounts, repeats, lists and unmounts a nullfs share" do
      next unless LibC.getuid == 0
      with_mount_tree do |base|
        with_trap_capture do |_traps|
          client = mount_client(tree_policy(base))
          source = "#{base}/src/data"
          target = "#{base}/jails/web/mnt"
          client.nullfs(source, target, true).should be_true
          File.read(File.join(target, "hello")).should eq("hi")
          FreeBSD::Mount.find(target).not_nil!.read_only?.should be_true
          client.nullfs(source, target, true).should be_false # the same mount again
          expect_raises(MtApi::Denied) { client.nullfs(source, target, false) }.reason.should eq("occupied")
          entries = client.mounts("#{base}/jails")
          entries.map(&.target).should eq([target])
          entries.first.type.should eq("nullfs")
          entries.first.source.should eq(source)
          entries.first.read_only.should be_true
          client.unmount(target).should be_true
          client.unmount(target).should be_false
          FreeBSD::Mount.mounted?(target).should be_false
        end
      end
    end

    it "mounts and unmounts the linuxulator set" do
      next unless LibC.getuid == 0
      with_mount_tree do |base|
        with_trap_capture do |_traps|
          client = mount_client(tree_policy(base))
          root = "#{base}/jails/web"
          count = begin
            client.linux(root)
          rescue MtApi::Failed
            next # the linuxulator filesystems are not available on this host
          end
          count.should eq(5)
          client.linux(root).should eq(0)
          client.mounts(root).map(&.type).sort!.should eq(%w[devfs fdescfs linprocfs linsysfs tmpfs])
          client.unmount_all(root).should eq(5)
          client.mounts(root).should be_empty
        end
      end
    end

    it "hides the host's devices in the linuxulator's /dev" do
      next unless LibC.getuid == 0
      with_mount_tree do |base|
        with_trap_capture do |_traps|
          client = mount_client(tree_policy(base))
          root = "#{base}/jails/web"
          begin
            client.linux(root)
          rescue MtApi::Failed
            next # the linuxulator filesystems are not available on this host
          end
          nodes = Dir.children("#{root}/compat/linux/dev")
          (nodes & %w[mem kmem io pci pf bpf geom.ctl mdctl]).should be_empty
          (%w[null zero random fd shm] - nodes).should be_empty
          FreeBSD::Mount.find("#{root}/compat/linux/dev/shm").not_nil!.type.should eq("tmpfs")
          client.unmount_all(root).should eq(5)
        end
      end
    end

    it "refuses a symlink, a directory others can write, and a mount above the limit" do
      next unless LibC.getuid == 0
      with_mount_tree do |base|
        with_trap_capture do |_traps|
          client = mount_client(tree_policy(base, max_mounts: 1))
          source = "#{base}/src/data"
          File.symlink("/etc", "#{base}/jails/web/link")
          expect_raises(MtApi::Denied) { client.nullfs(source, "#{base}/jails/web/link", true) }.reason.should eq("symlink or bad path")
          File.symlink("#{base}/src/data", "#{base}/src/alias")
          expect_raises(MtApi::Denied) { client.nullfs("#{base}/src/alias", "#{base}/jails/web/mnt", true) }.reason.should eq("symlink or bad path")
          File.chmod("#{base}/jails/web", 0o777)
          expect_raises(MtApi::Denied) { client.nullfs(source, "#{base}/jails/web/mnt", true) }.reason.should eq("untrusted path")
          File.chmod("#{base}/jails/web", 0o755)
          client.nullfs(source, "#{base}/jails/web/mnt", true).should be_true
          expect_raises(MtApi::LimitExceeded) { client.nullfs(source, "#{base}/jails/web/second", true) }
        end
      end
    end

    it "does not unmount what the policy would not mount" do
      next unless LibC.getuid == 0
      with_mount_tree do |base|
        with_trap_capture do |_traps|
          other = mount_client(tree_policy(base, source_prefixes: ["#{base}/elsewhere"]))
          wide = mount_client(tree_policy(base))
          target = "#{base}/jails/web/mnt"
          wide.nullfs("#{base}/src/data", target, true).should be_true
          expect_raises(MtApi::Denied) { other.unmount(target) }.reason.should eq("not owned")
          other.unmount_all("#{base}/jails").should eq(0)
          wide.unmount(target).should be_true
        end
      end
    end

    it "reports a busy mount" do
      next unless LibC.getuid == 0
      with_mount_tree do |base|
        with_trap_capture do |_traps|
          client = mount_client(tree_policy(base))
          target = "#{base}/jails/web/mnt"
          client.nullfs("#{base}/src/data", target, true).should be_true
          held = File.open(File.join(target, "hello"))
          begin
            expect_raises(MtApi::Busy) { client.unmount(target) }.target.should eq(target)
          ensure
            held.close
          end
          client.unmount(target).should be_true
        end
      end
    end
  {% end %}
end
