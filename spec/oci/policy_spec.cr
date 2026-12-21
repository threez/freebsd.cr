require "./spec_helper"
require "file_utils"

private alias O = FreeBSD::OCI

# A bundle directory (with a rootfs) that is removed afterwards.
private def with_policy_bundle(& : String ->)
  dir = File.join(Dir.tempdir, "oci-policy-spec-#{Process.pid}-#{Random::Secure.hex(3)}")
  Dir.mkdir_p(File.join(dir, "rootfs"))
  File.chmod(dir, 0o700)
  begin
    yield dir
  ensure
    FileUtils.rm_rf(dir)
  end
end

private def policy_convert(bundle : String, extra : String, policy : O::Policy = O::Policy.default, root : String = "rootfs")
  json = %({"ociVersion": "1.0.2", "root": {"path": #{root.to_json}}#{extra}})
  O.convert(O::Config.parse(json), "ct", bundle, policy)
end

describe "FreeBSD::OCI::Policy (JAIL-1)" do
  it "accepts a plain container below the bundle" do
    with_policy_bundle do |bundle|
      Dir.mkdir_p(File.join(bundle, "data"))
      extra = %(, "mounts": [{"destination": "/data", "type": "bind", "source": "data"}, {"destination": "/dev", "type": "devfs", "options": ["ruleset=4"]}, {"destination": "/tmp", "type": "tmpfs"}])
      conversion = policy_convert(bundle, extra)
      conversion.spec.mounts.size.should eq(3)
    end
  end

  it "refuses host privileges by default" do
    with_policy_bundle do |bundle|
      attacks = {
        "ruleset 0 (every device node)" => %(, "mounts": [{"destination": "/dev", "type": "devfs", "options": ["ruleset=0"]}]),
        "an unlisted ruleset"           => %(, "mounts": [{"destination": "/dev", "type": "devfs", "options": ["ruleset=9"]}]),
        "a bind of a host directory"    => %(, "mounts": [{"destination": "/h", "type": "bind", "source": "/etc"}]),
        "a bind of the host root"       => %(, "mounts": [{"destination": "/h", "type": "bind", "source": "/"}]),
        "a bind through ../"            => %(, "mounts": [{"destination": "/h", "type": "bind", "source": "../../../etc"}]),
        "allow.mount"                   => %(, "freebsd": {"jail": {"allow": ["mount"]}}),
        "allow.raw_sockets annotation"  => %(, "annotations": {"org.freebsd.jail.allow.raw_sockets": "true"}),
        "own devfs rules"               => %(, "mounts": [{"destination": "/dev", "type": "devfs"}], "freebsd": {"devfs": {"rules": ["path * unhide"]}}),
        "an extra device"               => %(, "mounts": [{"destination": "/dev", "type": "devfs"}], "freebsd": {"devices": [{"path": "/dev/kmem"}]}),
        "a devfs include of ruleset 5"  => %(, "freebsd": {"devfs": {"include": 5}}),
        "a host interface"              => %(, "freebsd": {"network": {"interfaces": [{"name": "em0"}]}}),
        "enforce_statfs 0"              => %(, "freebsd": {"jail": {"enforceStatfs": 0}}),
        "a fixed jid"                   => %(, "annotations": {"org.freebsd.jail.jid": "1"}),
        "a parent jail"                 => %(, "annotations": {"org.freebsd.parentJail": "other"}),
        "the host's SysV shm"           => %(, "annotations": {"org.freebsd.jail.sysvshm": "inherit"}),
      }
      attacks.each do |name, extra|
        policy_convert(bundle, extra)
        fail "#{name} was accepted"
      rescue ex : O::PolicyError
        ex.message.to_s.should contain("not allowed by the OCI policy")
        ex.should be_a(O::InvalidConfigError)
      end
    end
  end

  it "refuses / and other roots outside the bundle" do
    with_policy_bundle do |bundle|
      expect_raises(O::PolicyError, /root\.path/) { policy_convert(bundle, "", root: "/") }
      expect_raises(O::PolicyError, /root\.path/) { policy_convert(bundle, "", root: "/usr") }
      expect_raises(O::PolicyError, /root\.path/) { policy_convert(bundle, "", root: "../elsewhere") }
    end
  end

  it "resolves symlinks before checking a bind source or a root" do
    with_policy_bundle do |bundle|
      File.symlink("/etc", File.join(bundle, "link"))
      extra = %(, "mounts": [{"destination": "/h", "type": "bind", "source": "link"}])
      expect_raises(O::PolicyError, /bind source/) { policy_convert(bundle, extra) }
      expect_raises(O::PolicyError, /root\.path/) { policy_convert(bundle, "", root: "link") }
    end
  end

  it "mounts bind sources nosuid whatever the config says, unless trusted" do
    with_policy_bundle do |bundle|
      Dir.mkdir_p(File.join(bundle, "data"))
      extra = %(, "mounts": [{"destination": "/d", "type": "bind", "source": "data", "options": ["rbind", "rw"]}])
      policy_convert(bundle, extra).spec.mounts.first.flags.no_suid?.should be_true
      policy_convert(bundle, extra, O::Policy.trusted).spec.mounts.first.flags.no_suid?.should be_false
    end
  end

  it "grants what the policy names" do
    with_policy_bundle do |bundle|
      Dir.mkdir_p("#{bundle}-volumes")
      begin
        policy = O::Policy.new(bind_sources: ["#{bundle}-volumes"], allow_permissions: ["raw_sockets"],
          devices: ["pf", "bpf*"], interfaces: ["epair0b"], devfs_rulesets: [4, 5], devfs_rules: true,
          min_enforce_statfs: 1, parent_jail: true, fixed_jid: true, shared_sysv_ipc: true)
        extra = <<-JSON
          , "mounts": [{"destination": "/v", "type": "bind", "source": "#{bundle}-volumes"}, {"destination": "/dev", "type": "devfs", "options": ["ruleset=5"]}],
          "annotations": {"org.freebsd.jail.allow.raw_sockets": "true", "org.freebsd.jail.jid": "7", "org.freebsd.jail.sysvshm": "inherit", "org.freebsd.parentJail": "base"},
          "freebsd": {"jail": {"enforceStatfs": 1}, "devices": [{"path": "/dev/pf"}, {"path": "/dev/bpf0"}], "devfs": {"rules": ["path null unhide"]},
          "network": {"interfaces": [{"name": "epair0b"}]}}
          JSON
        conversion = policy_convert(bundle, extra, policy)
        conversion.spec.has_key?("allow.raw_sockets").should be_true
        conversion.parent.should eq("base")
        # What the grant does not name is still refused.
        expect_raises(O::PolicyError) { policy_convert(bundle, %(, "freebsd": {"jail": {"allow": ["mount"]}}), policy) }
        expect_raises(O::PolicyError) { policy_convert(bundle, %(, "mounts": [{"destination": "/h", "type": "bind", "source": "/etc"}]), policy) }
        expect_raises(O::PolicyError) { policy_convert(bundle, %(, "mounts": [{"destination": "/dev", "type": "devfs", "options": ["ruleset=0"]}]), policy) }
      ensure
        FileUtils.rm_rf("#{bundle}-volumes")
      end
    end
  end

  it "lets a config turn permissions off and use safe values" do
    with_policy_bundle do |bundle|
      extra = %(, "annotations": {"org.freebsd.jail.allow.mount": "false"}, "freebsd": {"jail": {"enforceStatfs": 2, "sysvshm": "new"}})
      policy_convert(bundle, extra).spec
    end
  end

  it "trusts everything with Policy.trusted" do
    with_policy_bundle do |bundle|
      extra = <<-JSON
        , "mounts": [{"destination": "/dev", "type": "devfs", "options": ["ruleset=0"]}, {"destination": "/h", "type": "bind", "source": "/etc"}],
        "freebsd": {"jail": {"allow": ["mount"]}}
        JSON
      policy_convert(bundle, "", O::Policy.trusted, root: "/").root.should eq("/")
      policy_convert(bundle, extra, O::Policy.trusted)
    end
  end

  it "needs absolute policy prefixes" do
    expect_raises(ArgumentError, /absolute/) { O::Policy.new(bind_sources: ["relative"]) }
  end
end

describe "FreeBSD::OCI numeric limits (JAIL-4, JAIL-13)" do
  it "rejects a tmpfs size that would wrap to 0 (unlimited)" do
    with_policy_bundle do |bundle|
      ["17179869184g", "18014398509481984k", "99999999999999999999"].each do |size|
        extra = %(, "mounts": [{"destination": "/t", "type": "tmpfs", "options": ["size=#{size}"]}])
        expect_raises(O::InvalidConfigError, /too large/) { policy_convert(bundle, extra) }
      end
      extra = %(, "mounts": [{"destination": "/t", "type": "tmpfs", "options": ["size=2g"]}])
      policy_convert(bundle, extra).spec.mounts.first.options.should contain({"size", (2_u64 << 30).to_s})
    end
  end

  it "rejects a cpu quota that overflows" do
    with_policy_bundle do |bundle|
      extra = %(, "linux": {"resources": {"cpu": {"quota": 9223372036854775807, "period": 1}}})
      expect_raises(O::InvalidConfigError, /too large/) { policy_convert(bundle, extra) }
    end
  end

  it "rejects a huge cpu range without allocating it" do
    with_policy_bundle do |bundle|
      started = Time.instant
      extra = %(, "linux": {"resources": {"cpu": {"cpus": "0-2147483647,0-2147483647"}}})
      expect_raises(O::InvalidConfigError, /0\.\.1023/) { policy_convert(bundle, extra) }
      (Time.instant - started).should be < 5.seconds
    end
  end
end

describe "FreeBSD::OCI::Config.from_file (JAIL-14)" do
  it "reads a normal config.json" do
    with_policy_bundle do |bundle|
      File.write(File.join(bundle, "config.json"), oci_minimal)
      O::Config.from_file(File.join(bundle, "config.json")).oci_version.should eq("1.0.2")
    end
  end

  it "refuses an oversized config.json" do
    with_policy_bundle do |bundle|
      path = File.join(bundle, "config.json")
      File.write(path, oci_minimal(%(, "annotations": {"k": "#{"x" * (O::Config::MAX_SIZE + 10)}"})))
      expect_raises(O::ParseError, /limit/) { O::Config.from_file(path) }
    end
  end

  it "refuses a FIFO, a device and a symlink instead of reading them" do
    with_policy_bundle do |bundle|
      fifo = File.join(bundle, "fifo.json")
      LibC.mkfifo(fifo, 0o600).should eq(0)
      expect_raises(O::ParseError, /not a regular file/) { O::Config.from_file(fifo) }
      expect_raises(O::ParseError, /not a regular file/) { O::Config.from_file("/dev/zero") }
      File.write(File.join(bundle, "real.json"), oci_minimal)
      File.symlink(File.join(bundle, "real.json"), File.join(bundle, "config.json"))
      expect_raises(O::ParseError, /symlink/) { O::Config.from_file(File.join(bundle, "config.json")) }
      expect_raises(O::ParseError, /cannot read/) { O::Config.from_file(File.join(bundle, "missing.json")) }
    end
  end
end

private def with_state_dir(mode : Int32 = 0o700, & : String ->)
  root = File.join(Dir.tempdir, "oci-secroot-#{Process.pid}-#{Random::Secure.hex(3)}")
  Dir.mkdir_p(root)
  File.chmod(root, mode)
  begin
    yield root
  ensure
    FileUtils.rm_rf(root)
  end
end

describe "FreeBSD::OCI::Runtime state root (JAIL-14)" do
  it "refuses a state root that others can write to" do
    with_state_dir(0o777) do |root|
      expect_raises(O::Error, /writable by group or others/) { O::Runtime.new(root).state("web") }
    end
    with_state_dir(0o770) do |root|
      expect_raises(O::Error, /writable/) { O::Runtime.new(root).state("web") }
    end
  end

  it "refuses a state root that is a symlink" do
    with_state_dir do |real|
      link = "#{real}-link"
      File.symlink(real, link)
      begin
        expect_raises(O::Error, /not usable/) { O::Runtime.new(link).state("web") }
      ensure
        File.delete(link)
      end
    end
  end

  it "checks the owner and mode of the root" do
    O::Runtime.check_root_stat!("/r", 1000, 0o40700, 1000)
    O::Runtime.check_root_stat!("/r", 0, 0o40755, 1000)
    expect_raises(O::Error, /owned by uid 4242/) { O::Runtime.check_root_stat!("/r", 4242, 0o40700, 1000) }
    expect_raises(O::Error, /writable/) { O::Runtime.check_root_stat!("/r", 1000, 0o40775, 1000) }
    expect_raises(O::Error, /writable/) { O::Runtime.check_root_stat!("/r", 1000, 0o40722, 1000) }
  end

  it "does not follow a lock file that is a symlink" do
    with_state_dir do |root|
      victim = File.join(root, "victim")
      File.write(victim, "precious")
      File.symlink(victim, File.join(root, "web.lock"))
      expect_raises(O::Error, /cannot open lock/) { O::Runtime.new(root).state("web") }
      File.read(victim).should eq("precious")
    end
  end

  it "does not truncate an existing lock file" do
    with_state_dir do |root|
      File.write(File.join(root, "web.lock"), "keep")
      expect_raises(O::NotFoundError) { O::Runtime.new(root).state("web") }
      File.read(File.join(root, "web.lock")).should eq("keep")
    end
  end

  it "refuses a state.json that is a symlink or too large" do
    with_state_dir do |root|
      Dir.mkdir_p(File.join(root, "a"))
      File.write(File.join(root, "target"), "{}")
      File.symlink(File.join(root, "target"), File.join(root, "a", "state.json"))
      expect_raises(O::Error, /symlink/) { O::Runtime.new(root).state("a") }
      Dir.mkdir_p(File.join(root, "b"))
      File.write(File.join(root, "b", "state.json"), " " * (O::Runtime::MAX_STATE_SIZE + 1))
      expect_raises(O::Error, /bytes/) { O::Runtime.new(root).state("b") }
    end
  end

  it "refuses a state.json that names another container or relative mounts" do
    with_state_dir do |root|
      Dir.mkdir_p(File.join(root, "web"))
      write = ->(state : O::State) { File.write(File.join(root, "web", "state.json"), state.to_json) }
      other = O::State.new("1.0.2", "web", O::Status::Created, "/b", "other-jail")
      write.call(other)
      expect_raises(O::Error, /corrupt state/) { O::Runtime.new(root).state("web") }
      bad = O::State.new("1.0.2", "web", O::Status::Created, "/b", "web")
      bad.mounts = ["/jails/web/../../etc"]
      write.call(bad)
      expect_raises(O::Error, /bad mount path/) { O::Runtime.new(root).state("web") }
      bad.mounts = ["relative"]
      write.call(bad)
      expect_raises(O::Error, /bad mount path/) { O::Runtime.new(root).state("web") }
    end
  end
end

describe "FreeBSD::OCI::Runtime liveness (JAIL-15)" do
  it "compares pids exactly" do
    O::Runtime.pid_in?([1, 2, 3], 2).should be_true
    O::Runtime.pid_in?([] of Int32, 2).should be_false
    O::Runtime.pid_in?([1, 3], 2).should be_false
  end
end

# A jail spec with the given tmpfs destinations (never created as a jail).
private def mount_spec(*destinations : String) : FreeBSD::Jail::Spec
  spec = FreeBSD::Jail::Spec.new("sec")
  destinations.each { |destination| spec.mount_tmpfs(destination) }
  spec
end

private def with_open_root(root : String, & : Int32 ->)
  fd = O::Runtime.open_root(root)
  begin
    yield fd
  ensure
    LibC.close(fd)
  end
end

describe "FreeBSD::OCI::Runtime mount points (JAIL-2)" do
  it "creates mount points below the root with real directories" do
    with_state_dir do |root|
      spec = mount_spec("/a/b/c", "/tmp")
      spec.path(root)
      with_open_root(root) { |fd| O::Runtime.prepare_mountpoints(fd, root, spec) }
      File.info(File.join(root, "a/b/c")).directory?.should be_true
      File.info(File.join(root, "tmp")).directory?.should be_true
    end
  end

  it "creates the empty file of a file bind mount" do
    with_state_dir do |root|
      source = File.join(root, "source.txt")
      File.write(source, "x")
      rootfs = File.join(root, "rootfs")
      Dir.mkdir(rootfs)
      spec = FreeBSD::Jail::Spec.new("sec")
      spec.path(rootfs)
      spec.mount(FreeBSD::Mount::Spec.nullfs(source, "/etc/file.conf"))
      with_open_root(rootfs) { |fd| O::Runtime.prepare_mountpoints(fd, rootfs, spec) }
      File.file?(File.join(rootfs, "etc/file.conf")).should be_true
    end
  end

  it "refuses a symlink anywhere on the way and creates nothing through it" do
    with_state_dir do |root|
      outside = "#{root}-outside"
      Dir.mkdir_p(outside)
      begin
        File.symlink(outside, File.join(root, "escape"))
        spec = mount_spec("/escape/new")
        with_open_root(root) do |fd|
          expect_raises(O::InvalidConfigError, /cannot be used/) { O::Runtime.prepare_mountpoints(fd, root, spec) }
        end
        Dir.children(outside).should be_empty
        # a symlink as the mount point itself
        File.symlink(outside, File.join(root, "leaf"))
        with_open_root(root) do |fd|
          expect_raises(O::InvalidConfigError) { O::Runtime.prepare_mountpoints(fd, root, mount_spec("/leaf")) }
        end
      ensure
        FileUtils.rm_rf(outside)
      end
    end
  end

  it "refuses a mount point below a file and a root that is a symlink" do
    with_state_dir do |root|
      File.write(File.join(root, "plain"), "")
      with_open_root(root) do |fd|
        expect_raises(O::InvalidConfigError) { O::Runtime.prepare_mountpoints(fd, root, mount_spec("/plain/sub")) }
      end
      File.symlink(root, "#{root}-rl")
      begin
        expect_raises(O::InvalidConfigError, /symlink/) { O::Runtime.open_root("#{root}-rl") }
      ensure
        File.delete("#{root}-rl")
      end
    end
  end

  it "checks again right before the mount: a directory swapped for a symlink is caught" do
    with_state_dir do |root|
      outside = "#{root}-outside"
      Dir.mkdir_p(outside)
      begin
        spec = mount_spec("/data/sub")
        spec.path(root)
        with_open_root(root) do |fd|
          guard = O::Runtime.prepare_mountpoints(fd, root, spec)
          host = spec.host_mounts.first.path
          guard.call(host) # untouched: fine
          # The attacker swaps /data for a symlink after preparation.
          FileUtils.rm_rf(File.join(root, "data"))
          File.symlink(outside, File.join(root, "data"))
          expect_raises(O::InvalidConfigError, /cannot be used/) { guard.call(host) }
          Dir.children(outside).should be_empty
        end
      ensure
        FileUtils.rm_rf(outside)
      end
    end
  end
end
