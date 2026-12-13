require "./spec_helper"

describe FreeBSD::Mount::Spec do
  it "builds nmount pairs for nullfs, tmpfs and devfs" do
    nullfs = FreeBSD::Mount::Spec.nullfs("/usr/src", "/jails/b/usr/src", read_only: true) { nosuid }
    nullfs.to_iov_pairs.should eq([{"fstype", "nullfs"}, {"fspath", "/jails/b/usr/src"}, {"target", "/usr/src"}])
    nullfs.flags.should eq(FreeBSD::Mount::Flags::ReadOnly | FreeBSD::Mount::Flags::NoSuid)

    tmpfs = FreeBSD::Mount::Spec.tmpfs("/tmp/x", size: "512m", mode: 0o1777, uid: 80, inodes: 1000)
    tmpfs.to_iov_pairs.should eq([
      {"fstype", "tmpfs"}, {"fspath", "/tmp/x"}, {"from", "tmpfs"},
      {"size", "512m"}, {"mode", "1777"}, {"uid", "80"}, {"inodes", "1000"},
    ])

    devfs = FreeBSD::Mount::Spec.devfs("/j/dev", ruleset: 4) { emptydir }
    devfs.to_iov_pairs.should eq([{"fstype", "devfs"}, {"fspath", "/j/dev"}, {"from", "devfs"}, {"ruleset", "4"}, {"emptydir", nil}])
    FreeBSD::Mount::Spec.procfs("/p").to_iov_pairs.last.should eq({"from", "procfs"})
    FreeBSD::Mount::Spec.fdescfs("/f").type.should eq("fdescfs")
  end

  it "takes any filesystem and option" do
    spec = FreeBSD::Mount::Spec.new(:linprocfs, "/compat/linux/proc", "linprocfs")
    spec.option("x", 1).option("x", 2).option("flag").noexec.noatime.nocover
    spec.options.should eq([{"x", "2"}, {"flag", nil}, {"nocover", nil}])
    spec.flags.should eq(FreeBSD::Mount::Flags::NoExec | FreeBSD::Mount::Flags::NoAtime)
    spec.read_only.read_only(false).flags.read_only?.should be_false
    spec.to_s.should eq("linprocfs on /compat/linux/proc (linprocfs)")
  end

  it "relocates with flags and options" do
    spec = FreeBSD::Mount::Spec.tmpfs("/tmp", size: "1m") { read_only }
    moved = spec.relocate("/jails/a/tmp")
    moved.path.should eq("/jails/a/tmp")
    moved.flags.read_only?.should be_true
    moved.options.should eq(spec.options)
  end

  it "rejects relative mount points" do
    expect_raises(ArgumentError, /absolute/) { FreeBSD::Mount::Spec.tmpfs("tmp") }
  end
end

describe FreeBSD::Mount do
  it "lists what is mounted" do
    {% if flag?(:freebsd) %}
      all = FreeBSD::Mount.all
      all.should_not be_empty
      root = FreeBSD::Mount.of("/")
      root.path.should eq("/")
      all.map(&.path).should contain("/")
      FreeBSD::Mount.find("/").should_not be_nil
      FreeBSD::Mount.mounted?("/").should be_true
      root.total_bytes.should be > 0
      FreeBSD::Mount.of("/etc").path.should eq(FreeBSD::Mount.of("/").path) unless FreeBSD::Mount.mounted?("/etc")
      dev = FreeBSD::Mount.find("/dev")
      dev.try(&.type).should eq("devfs") if dev
      expect_raises(FreeBSD::Mount::NotFoundError) { FreeBSD::Mount.of("/nonexistent/crspec") }
      FreeBSD::Mount.mounted?("/nonexistent/crspec").should be_false
    {% else %}
      expect_raises(FreeBSD::Mount::UnsupportedPlatformError) { FreeBSD::Mount.all }
    {% end %}
  end

  it "needs root to mount" do
    {% if flag?(:freebsd) %}
      next if MOUNT_ROOT
      expect_raises(FreeBSD::Mount::PermissionError) { FreeBSD::Mount.tmpfs(Dir.tempdir) }
    {% end %}
  end

  it "records mounts in jail specs, below the jail path" do
    spec = FreeBSD::Jail.spec("web") do
      path "/jails/web"
      mount "/usr/src", read_only: true
      mount "/data/web", at: "/var/db"
      mount_tmpfs size: "64m"
      mount_devfs
      mount_procfs
    end
    spec.params.map(&.first).should eq(["name", "path"])
    spec.host_mounts.map(&.to_s).should eq([
      "/usr/src on /jails/web/usr/src (nullfs, read-only)",
      "/data/web on /jails/web/var/db (nullfs)",
      "tmpfs on /jails/web/tmp (tmpfs)",
      "devfs on /jails/web/dev (devfs)",
      "procfs on /jails/web/proc (procfs)",
    ])
    spec.host_mounts[2].options.should contain({"mode", "1777"})
    spec.host_mounts[3].options.should eq([{"ruleset", "4"}])
    expect_raises(ArgumentError, /needs a path/) { FreeBSD::Jail.spec("x") { mount_tmpfs }.host_mounts }
  end
end
