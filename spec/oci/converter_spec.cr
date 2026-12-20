require "./spec_helper"

private alias O = FreeBSD::OCI

private def warning_fields(conversion) : Array(String)
  conversion.warnings.map(&.field)
end

describe "FreeBSD::OCI.convert" do
  describe "a podman/ocijail config" do
    conversion = oci_convert
    spec = conversion.spec

    it "maps the jail identity" do
      spec["name"].should eq("ct")
      spec["path"].should eq("/bundle/rootfs")
      spec["host.hostname"].should eq("web")
      conversion.root.should eq("/bundle/rootfs")
    end

    it "maps freebsd.jail and org.freebsd.jail annotations, annotations winning" do
      spec["host"].should eq("new")
      spec["enforce_statfs"].should eq("1")
      spec["allow.set_hostname"].should eq("true")
      spec["allow.raw_sockets"].should eq("true")
      spec["allow.mount.zfs"].should eq("false")
      spec["ip4.addr"].should eq("192.0.2.10,192.0.2.11")
      spec["sysvshm"].should eq("new")
      spec["ip6"].should eq("inherit")
      spec.has_key?("ip4").should be_false
      spec.has_key?("vnet").should be_false
    end

    it "maps mounts in order" do
      mounts = spec.mounts
      mounts.map(&.type).should eq(["devfs", "fdescfs", "tmpfs", "nullfs", "procfs"])
      mounts.map(&.path).should eq(["/dev", "/dev/fd", "/tmp", "/data", "/proc"])
      tmpfs = mounts[2]
      tmpfs.options.should contain({"size", "67108864"})
      tmpfs.options.should contain({"mode", "1777"})
      tmpfs.flags.no_suid?.should be_true
      bind = mounts[3]
      bind.from.should eq("/srv/data")
      bind.flags.read_only?.should be_true
      bind.flags.no_suid?.should be_true
    end

    it "mounts devfs with the ruleset of freebsd.devices and freebsd.devfs" do
      spec.devfs_rules.map(&.to_s).should eq(["include 4", "path pf unhide mode 660", "path bpf* unhide"])
      host = spec.tap(&.path("/jails/ct")).host_mounts.first
      host.path.should eq("/jails/ct/dev")
    end

    it "maps resources to rctl limits and cpus" do
      limits = spec.limits
      limits.map(&.resource).should eq([
        FreeBSD::Rctl::Resource::Vmemoryuse, FreeBSD::Rctl::Resource::Pcpu, FreeBSD::Rctl::Resource::Maxproc,
      ])
      limits.map(&.amount).should eq([268435456, 50, 100])
      spec.cpu_list.should eq([0, 1])
      spec.rules_for("ct").first.to_s.should eq("jail:ct:vmemoryuse:deny=268435456")
    end

    it "builds the process" do
      process = conversion.process.not_nil!
      process.args.should eq(["/bin/sh", "-c", "echo hello"])
      process.env.should eq({"PATH" => "/usr/bin:/bin", "TERM" => "xterm", "HOME" => "/root"})
      process.cwd.should eq("/")
      process.root?.should be_true
    end

    it "reports what it cannot apply, with kinds" do
      fields = warning_fields(conversion)
      fields.should contain("mounts[5].type")
      fields.should contain("linux.namespaces")
      fields.should contain("linux.resources.memory.swap")
      fields.should contain("linux.resources.memory.limit")
      fields.should contain("process.noNewPrivileges")
      conversion.warnings.find! { |w| w.field == "mounts[5].type" }.kind.should eq(O::Warning::Kind::Unsupported)
      conversion.warnings.find! { |w| w.field == "process.noNewPrivileges" }.kind.should eq(O::Warning::Kind::Ignored)
      conversion.warnings.find! { |w| w.field == "linux.resources.cpu.quota" }.kind.should eq(O::Warning::Kind::Approximated)
      conversion.warnings?(O::Warning::Kind::Approximated).size.should eq(2)
      conversion.warnings.first.to_s.should contain(": ")
    end
  end

  it "defaults to the host's network stacks" do
    spec = oci_convert(oci_minimal).spec
    spec["ip4"].should eq("inherit")
    spec["ip6"].should eq("inherit")
    spec.has_key?("host.hostname").should be_false
  end

  it "gives a vnet no inherited stacks" do
    conversion = oci_convert(oci_minimal(%(, "freebsd": {"network": {"interfaces": [{"name": "epair0b", "addresses": ["10.0.0.2/24"]}], "defaultRoute": "10.0.0.1"}})))
    spec = conversion.spec
    spec.has_key?("ip4").should be_false
    spec.vnet_interfaces.should eq(["epair0b"])
    spec.route_entries.size.should eq(1)
  end

  it "reads the vnet annotation" do
    spec = oci_convert(oci_minimal(%(, "annotations": {"org.freebsd.jail.vnet": "new"}))).spec
    spec["vnet"].should eq("new")
    spec.has_key?("ip4").should be_false
  end

  it "takes ip addresses from freebsd.jail in both spellings" do
    camel = oci_convert(oci_minimal(%(, "freebsd": {"jail": {"ip4Addr": ["10.0.0.1", "10.0.0.2"]}}))).spec
    camel["ip4.addr"].should eq("10.0.0.1,10.0.0.2")
    dotted = oci_convert(oci_minimal(%(, "freebsd": {"jail": {"ip6.addr": "::1", "enforce_statfs": 2, "ip4": "disable"}}))).spec
    dotted["ip6.addr"].should eq("::1")
    dotted["enforce_statfs"].should eq("2")
    dotted["ip4"].should eq("disable")
  end

  it "records the parent jail by name" do
    oci_convert(oci_minimal(%(, "annotations": {"org.freebsd.parentJail": "base"}))).parent.should eq("base")
    oci_convert(oci_minimal(%(, "freebsd": {"jail": {"parent": "p"}}))).parent.should eq("p")
    oci_convert(oci_minimal).parent.should be_nil
  end

  it "warns about unknown jail settings and annotations" do
    conversion = oci_convert(oci_minimal(%(, "freebsd": {"jail": {"bogus": 1}}, "annotations": {"org.freebsd.jail.nope": "x"})))
    warning_fields(conversion).should eq(["freebsd.jail.bogus", "annotations[\"org.freebsd.jail.nope\"]"])
  end

  it "warns about hooks, rlimits, capabilities, terminal and a read-only root" do
    json = <<-JSON
      {"ociVersion": "1.0.2", "root": {"path": "r", "readonly": true},
       "hooks": {"poststop": [{"path": "/bin/true"}]},
       "process": {"args": ["x"], "terminal": true, "capabilities": {"bounding": ["CAP_KILL"]},
                   "rlimits": [{"type": "RLIMIT_NOFILE", "hard": 1024, "soft": 1024}]},
       "solaris": {}}
      JSON
    fields = warning_fields(oci_convert(json))
    fields.should eq(["root.readonly", "solaris", "hooks", "process.terminal", "process.capabilities", "process.rlimits"])
  end

  describe "mounts" do
    it "resolves relative bind sources against the bundle" do
      spec = oci_convert(oci_minimal(%(, "mounts": [{"destination": "/in", "source": "data"}]))).spec
      spec.mounts.first.from.should eq("/bundle/data")
      spec.mounts.first.type.should eq("nullfs")
    end

    it "normalises destinations and refuses escapes" do
      spec = oci_convert(oci_minimal(%(, "mounts": [{"destination": "/a/./b//c/../d", "type": "tmpfs"}]))).spec
      spec.mounts.first.path.should eq("/a/b/d")
      expect_raises(O::InvalidConfigError, /escapes/) do
        oci_convert(oci_minimal(%(, "mounts": [{"destination": "/../x", "type": "tmpfs"}])))
      end
    end

    it "requires a source for bind mounts" do
      expect_raises(O::InvalidConfigError, /source/) do
        oci_convert(oci_minimal(%(, "mounts": [{"destination": "/x", "type": "bind"}])))
      end
    end

    it "maps linux proc and skips linux-only filesystems" do
      conversion = oci_convert(oci_minimal(%(, "mounts": [{"destination": "/proc", "type": "proc"}, {"destination": "/dev/pts", "type": "devpts"}, {"destination": "/x", "type": "weirdfs"}])))
      conversion.spec.mounts.map(&.type).should eq(["procfs"])
      warning_fields(conversion).should eq(["mounts[1].type", "mounts[2].type"])
    end

    it "treats a mount without type but with a source as a bind mount" do
      oci_convert(oci_minimal(%(, "mounts": [{"destination": "/x", "source": "/y"}]))).spec.mounts.first.type.should eq("nullfs")
    end

    it "converts tmpfs sizes and rejects bad ones" do
      spec = oci_convert(oci_minimal(%(, "mounts": [{"destination": "/t", "type": "tmpfs", "options": ["size=1k", "nr_inodes=100", "uid=5", "gid=6"]}]))).spec
      spec.mounts.first.options.should eq([{"size", "1024"}, {"inodes", "100"}, {"uid", "5"}, {"gid", "6"}])
      expect_raises(O::InvalidConfigError, /size/) do
        oci_convert(oci_minimal(%(, "mounts": [{"destination": "/t", "type": "tmpfs", "options": ["size=50%"]}])))
      end
      expect_raises(O::InvalidConfigError, /octal/) do
        oci_convert(oci_minimal(%(, "mounts": [{"destination": "/t", "type": "tmpfs", "options": ["mode=rwx"]}])))
      end
    end

    it "ignores bind plumbing options and flags the rest" do
      conversion = oci_convert(oci_minimal(%(, "mounts": [{"destination": "/x", "source": "/y", "options": ["rbind", "rprivate", "nodev", "rw", "bizarre", "size=1"]}])))
      conversion.warnings.map(&.field).should eq(["mounts[0].options", "mounts[0].options"])
      conversion.warnings.map(&.kind).uniq!.should eq([O::Warning::Kind::Ignored])
    end

    it "takes the devfs ruleset from the mount options" do
      spec = oci_convert(oci_minimal(%(, "mounts": [{"destination": "/dev", "type": "devfs", "options": ["ruleset=5"]}]))).spec
      spec.tap(&.path("/j")).host_mounts.first.options.should contain({"ruleset", "5"})
    end

    it "warns when devfs rules have no devfs mount" do
      conversion = oci_convert(oci_minimal(%(, "freebsd": {"devices": [{"path": "pf"}]})))
      warning_fields(conversion).should eq(["freebsd.devfs"])
      conversion.spec.devfs_rules.should be_empty
    end
  end

  describe "resources" do
    it "ignores unlimited values and takes freebsd.resources like linux.resources" do
      conversion = oci_convert(oci_minimal(%(, "freebsd": {"resources": {"pids": {"limit": -1}, "memory": {"limit": 1024}}})))
      conversion.spec.limits.map(&.resource).should eq([FreeBSD::Rctl::Resource::Vmemoryuse])
      warning_fields(conversion).should eq(["freebsd.resources.memory.limit"])
    end

    it "rounds quota up to at least 1 percent and checks cpu lists" do
      spec = oci_convert(oci_minimal(%(, "linux": {"resources": {"cpu": {"quota": 10, "period": 100000, "shares": 2, "mems": "0"}}}))).spec
      spec.limits.first.amount.should eq(1)
      expect_raises(O::InvalidConfigError, /cpus/) do
        oci_convert(oci_minimal(%(, "linux": {"resources": {"cpu": {"cpus": "x"}}})))
      end
      expect_raises(O::InvalidConfigError, /period/) do
        oci_convert(oci_minimal(%(, "linux": {"resources": {"cpu": {"quota": 1, "period": 0}}})))
      end
    end
  end

  describe "validation" do
    it "needs a root" do
      expect_raises(O::InvalidConfigError, /root/) { oci_convert(%({"ociVersion": "1.0.0"})) }
    end

    it "rejects bad env, modes and permission names" do
      expect_raises(O::InvalidConfigError, /NAME=value/) { oci_convert(oci_minimal(%(, "process": {"args": ["x"], "env": ["NOEQUALS"]}))) }
      expect_raises(O::InvalidConfigError, /one of/) { oci_convert(oci_minimal(%(, "freebsd": {"jail": {"vnet": "disable"}}))) }
      expect_raises(O::InvalidConfigError, /permission/) { oci_convert(oci_minimal(%(, "freebsd": {"jail": {"allow": ["x y"]}}))) }
      expect_raises(O::InvalidConfigError, /true or false/) { oci_convert(oci_minimal(%(, "annotations": {"org.freebsd.jail.allow.raw_sockets": "maybe"}))) }
    end

    it "produces parameters libjail accepts" do
      oci_convert.spec.params.each { |name, _| name.should_not be_empty }
    end
  end

  describe "ProcessPlan" do
    it "is not root-simple with a user, groups or umask" do
      plan = oci_convert(oci_minimal(%(, "process": {"args": ["x"], "user": {"uid": 1000, "gid": 1000, "umask": 18, "additionalGids": [5]}}))).process.not_nil!
      plan.root?.should be_false
      plan.uid.should eq(1000)
      plan.additional_gids.should eq([5])
      plan.umask.should eq(18)
    end
  end
end
