require "./spec_helper"

private def devfs_ruleset_loaded?(number : Int) : Bool
  output = IO::Memory.new
  Process.run("/sbin/devfs", ["rule", "-s", number.to_s, "show"], output: output, error: Process::Redirect::Close).success? &&
    !output.to_s.strip.empty?
end

# Root-only (CI): everything is mounted below fresh temporary directories
# and unmounted afterwards.
describe "FreeBSD::Mount (root)" do
  it "mounts, lists and unmounts a tmpfs" do
    pending!("requires root") unless MOUNT_ROOT
    with_mount_dir("tmpfs") do |dir|
      mount = FreeBSD::Mount.tmpfs(dir, size: "8m", mode: 0o750)
      mount.type.should eq("tmpfs")
      mount.path.should eq(File.realpath(dir))
      mount.read_only?.should be_false
      mount.total_bytes.should be <= 8_u64 * 1024 * 1024
      mount.total_bytes.should be > 0
      File.info(dir).permissions.value.should eq(0o750)
      File.write(File.join(dir, "x"), "hello")
      FreeBSD::Mount.find(dir).should eq(mount)
      FreeBSD::Mount.all.should contain(mount)
      FreeBSD::Mount.of(File.join(dir, "x")).path.should eq(mount.path)

      mount.unmount
      FreeBSD::Mount.mounted?(dir).should be_false
      File.exists?(File.join(dir, "x")).should be_false
      expect_raises(FreeBSD::Mount::NotFoundError, /not a mount point/) { FreeBSD::Mount.unmount(dir) }
    end
  end

  it "mounts a read-only nullfs view" do
    pending!("requires root") unless MOUNT_ROOT
    with_mount_dir("nullfs") do |dir|
      source = File.join(dir, "source")
      target = File.join(dir, "target")
      Dir.mkdir(source)
      Dir.mkdir(target)
      File.write(File.join(source, "marker"), "from source")

      view = FreeBSD::Mount.nullfs(source, target, read_only: true) { nosuid }
      view.type.should eq("nullfs")
      view.from.should eq(File.realpath(source))
      view.read_only?.should be_true
      view.flags.no_suid?.should be_true
      File.read(File.join(target, "marker")).should eq("from source")
      expect_raises(File::Error) { File.write(File.join(target, "new"), "x") }

      # nullfs cannot be updated: unmount and mount again
      expect_raises(FreeBSD::Mount::NotSupportedError) { view.remount(read_only: false) }
      view.unmount
      FreeBSD::Mount.nullfs(source, target)
      File.write(File.join(target, "new"), "x")
      File.read(File.join(source, "new")).should eq("x")
    end
  end

  it "remounts a tmpfs read-only and back, keeping its flags" do
    pending!("requires root") unless MOUNT_ROOT
    with_mount_dir("remount") do |dir|
      mount = FreeBSD::Mount.tmpfs(dir) { noexec }
      File.write(File.join(dir, "x"), "1")
      frozen = mount.remount(read_only: true)
      frozen.read_only?.should be_true
      frozen.flags.no_exec?.should be_true
      expect_raises(File::Error) { File.write(File.join(dir, "y"), "2") }
      thawed = frozen.remount(read_only: false)
      thawed.read_only?.should be_false
      thawed.flags.no_exec?.should be_true
      File.write(File.join(dir, "y"), "2")
      File.read(File.join(dir, "x")).should eq("1")
    end
  end

  it "passes the kernel's error message through" do
    pending!("requires root") unless MOUNT_ROOT
    with_mount_dir("errors") do |dir|
      expect_raises(FreeBSD::Mount::NotFoundError) { FreeBSD::Mount.nullfs("/nonexistent/crspec", dir) }
      expect_raises(FreeBSD::Mount::NotFoundError) { FreeBSD::Mount.tmpfs(File.join(dir, "missing")) }
      expect_raises(FreeBSD::Mount::UnknownTypeError) { FreeBSD::Mount.mount(:crspecfs, dir) }
      error = expect_raises(FreeBSD::Mount::Error) do
        FreeBSD::Mount.tmpfs(dir) { option "bogus", "1" }
      end
      error.message.to_s.should contain(dir)
      FreeBSD::Mount.mounted?(dir).should be_false
    end
  end

  it "refuses to cover a mount with nocover and a full directory with emptydir" do
    pending!("requires root") unless MOUNT_ROOT
    with_mount_dir("cover") do |dir|
      FreeBSD::Mount.tmpfs(dir)
      File.write(File.join(dir, "file"), "x")
      expect_raises(FreeBSD::Mount::Error) { FreeBSD::Mount.tmpfs(dir) { nocover } }
      expect_raises(FreeBSD::Mount::Error) { FreeBSD::Mount.tmpfs(dir) { emptydir } }
      FreeBSD::Mount.all.count { |mount| mount.path == File.realpath(dir) }.should eq(1)
    end
  end

  it "unmounts busy filesystems only when forced" do
    pending!("requires root") unless MOUNT_ROOT
    with_mount_dir("busy") do |dir|
      FreeBSD::Mount.tmpfs(dir)
      file = File.open(File.join(dir, "open"), "w")
      begin
        expect_raises(FreeBSD::Mount::BusyError) { FreeBSD::Mount.unmount(dir) }
        FreeBSD::Mount.unmount(dir, force: true)
        FreeBSD::Mount.mounted?(dir).should be_false
      ensure
        file.close rescue nil
      end
    end
  end

  it "unmounts by fsid, whatever the path leads to by now" do
    pending!("requires root") unless MOUNT_ROOT
    with_mount_dir("fsid") do |dir|
      Dir.mkdir_p(File.join(dir, "a/m"))
      Dir.mkdir_p(File.join(dir, "b/m"))
      wanted = FreeBSD::Mount.tmpfs(File.join(dir, "a/m"))
      other = FreeBSD::Mount.tmpfs(File.join(dir, "b/m"))
      begin
        File.rename(File.join(dir, "a"), File.join(dir, "moved"))
        File.symlink("b", File.join(dir, "a"))
        wanted.unmount_by_fsid
        mounted = FreeBSD::Mount.all.map(&.fsid)
        mounted.includes?(wanted.fsid).should be_false
        mounted.includes?(other.fsid).should be_true
        expect_raises(FreeBSD::Mount::NotFoundError, /no such file system/) { wanted.unmount_by_fsid }
      ensure
        other.unmount_by_fsid(force: true)
      end
    end
  end

  it "mounts for the length of a block" do
    pending!("requires root") unless MOUNT_ROOT
    with_mount_dir("with") do |dir|
      FreeBSD::Mount.with(FreeBSD::Mount::Spec.tmpfs(dir, size: "1m")) do |mount|
        mount.type.should eq("tmpfs")
        FreeBSD::Mount.mounted?(dir).should be_true
      end
      FreeBSD::Mount.mounted?(dir).should be_false
    end
  end

  it "mounts devfs filtered by a ruleset, and procfs" do
    pending!("requires root") unless MOUNT_ROOT
    with_mount_dir("devfs") do |dir|
      dev = File.join(dir, "dev")
      proc = File.join(dir, "proc")
      Dir.mkdir(dev)
      Dir.mkdir(proc)
      if devfs_ruleset_loaded?(4)
        FreeBSD::Mount.devfs(dev, ruleset: 4)
        File.exists?(File.join(dev, "null")).should be_true
        File.exists?(File.join(dev, "mem")).should be_false # hidden by devfsrules_jail
      else
        FreeBSD::Mount.devfs(dev)
        File.exists?(File.join(dev, "mem")).should be_true
      end
      FreeBSD::Mount.procfs(proc).type.should eq("procfs")
      Dir.exists?(File.join(proc, Process.pid.to_s)).should be_true
    end
  end
end

describe "FreeBSD::Jail with mounts (root)" do
  it "mounts before creating the jail and unmounts with it" do
    pending!("requires root") unless MOUNT_ROOT
    with_mount_dir("jail") do |dir|
      dir = File.realpath(dir)
      source = File.join(dir, "source")
      Dir.mkdir(source)
      File.write(File.join(source, "marker"), "visible in the jail")
      %w[data scratch dev].each { |sub| Dir.mkdir(File.join(dir, sub)) }

      spec = FreeBSD::Jail.spec("crspec_mount_#{Process.pid}") do
        path "/" # the jail sees the host tree, so the mounts sit below `dir`
        ip4 :disable
        mount source, at: File.join(dir, "data"), read_only: true
        mount_tmpfs File.join(dir, "scratch"), size: "4m"
        mount_devfs File.join(dir, "dev")
      end
      FreeBSD::Jail.with(spec) do |jail|
        FreeBSD::Mount.find(File.join(dir, "data")).try(&.read_only?).should be_true
        output = IO::Memory.new
        status = jail.run("/bin/sh", ["-c", "cat #{dir}/data/marker; ls #{dir}/dev/null; touch #{dir}/scratch/ok && echo writable"],
          output: output, error: output)
        status.success?.should be_true
        output.to_s.should contain("visible in the jail")
        output.to_s.should contain("#{dir}/dev/null")
        output.to_s.should contain("writable")
      end
      %w[data scratch dev].each { |sub| FreeBSD::Mount.mounted?(File.join(dir, sub)).should be_false }
    end
  end

  it "unmounts again when a mount or the jail fails" do
    pending!("requires root") unless MOUNT_ROOT
    with_mount_dir("jailfail") do |dir|
      dir = File.realpath(dir)
      Dir.mkdir(File.join(dir, "ok"))
      name = "crspec_mountfail_#{Process.pid}"
      expect_raises(FreeBSD::Mount::NotFoundError) do
        FreeBSD::Jail.create(name) do
          path "/"
          mount_tmpfs File.join(dir, "ok")
          mount_tmpfs File.join(dir, "missing")
        end
      end
      FreeBSD::Mount.mounted?(File.join(dir, "ok")).should be_false
      FreeBSD::Jail.find(name).should be_nil

      expect_raises(FreeBSD::Jail::Error) do
        FreeBSD::Jail.create(name) do
          path "/"
          mount_tmpfs File.join(dir, "ok")
          param "securelevel", "bogus"
        end
      end
      FreeBSD::Mount.mounted?(File.join(dir, "ok")).should be_false

      spec = FreeBSD::Jail.spec(name) do
        path "/"
        mount_tmpfs File.join(dir, "ok")
      end
      jail = spec.create
      FreeBSD::Mount.mounted?(File.join(dir, "ok")).should be_true
      jail.remove
      spec.unmount # persistent jails: the caller unmounts
      FreeBSD::Mount.mounted?(File.join(dir, "ok")).should be_false
    end
  end
end
