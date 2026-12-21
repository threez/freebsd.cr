require "./spec_helper"
require "../../src/freebsd/jail/all"

# Root-only (CI): snapshots, clones, holds and send/receive.
describe "FreeBSD::ZFS snapshots (root)" do
  it "takes, lists and opens snapshots" do
    pending!("requires root") unless ZFS_ROOT
    with_test_fs("snap") do |fs|
      a = fs.snapshot("a")
      b = fs.snapshot("b") { user "com.example:keep", "7d" }
      a.should be_a(FreeBSD::ZFS::Snapshot)
      a.name.should eq("#{fs.name}@a")
      a.dataset_name.should eq(fs.name)
      a.snapshot_name.should eq("a")
      a.short_name.should eq("a")
      a.dataset.name.should eq(fs.name)
      a.parent.try(&.name).should eq(fs.name)
      a.kind.should eq(FreeBSD::ZFS::Kind::Snapshot)
      b["com.example:keep"].should eq("7d")
      fs.snapshots.map(&.snapshot_name).should eq(["a", "b"])
      fs.snapshot?("b").try(&.name).should eq(b.name)
      fs.snapshot?("zzz").should be_nil
      FreeBSD::ZFS.snapshot!(a.name).guid.to_s.should eq(zget("guid", a.name))
      expect_raises(FreeBSD::ZFS::TypeMismatchError) { FreeBSD::ZFS.snapshot!(fs.name) }
      expect_raises(FreeBSD::ZFS::ExistsError) { fs.snapshot("a") }
    end
  end

  it "snapshots a tree atomically" do
    pending!("requires root") unless ZFS_ROOT
    with_test_fs("rsnap") do |fs|
      FreeBSD::ZFS.create("#{fs.name}/x/y", parents: true)
      fs.snapshot("all", recursive: true)
      %w[x x/y].each { |sub| FreeBSD::ZFS.exists?("#{fs.name}/#{sub}@all").should be_true }
      FreeBSD::ZFS.snapshot!("#{fs.name}@all").rename("#{fs.name}@renamed", recursive: true)
      FreeBSD::ZFS.exists?("#{fs.name}/x/y@renamed").should be_true
    end
  end

  it "rolls back to a snapshot" do
    pending!("requires root") unless ZFS_ROOT
    with_test_fs("roll") do |fs|
      dir = fs.mounted_at || fail "not mounted"
      File.write(File.join(dir, "file"), "v1")
      first = fs.snapshot("v1")
      File.write(File.join(dir, "file"), "v2")
      second = fs.snapshot("v2")
      File.write(File.join(dir, "file"), "v3")

      second.rollback
      File.read(File.join(dir, "file")).should eq("v2")

      expect_raises(FreeBSD::ZFS::BusyError, /more recent/) { fs.rollback(first) }
      fs.snapshots.size.should eq(2)
      fs.rollback("v1", destroy_newer: true)
      File.read(File.join(dir, "file")).should eq("v1")
      fs.snapshots.map(&.snapshot_name).should eq(["v1"])
    end
  end

  it "clones and promotes" do
    pending!("requires root") unless ZFS_ROOT
    with_test_fs("clone") do |fs|
      File.write(File.join(fs.mounted_at.not_nil!, "data"), "shared")
      snap = fs.snapshot("base")
      clone = snap.clone("#{fs.name}/copy") { user "com.example:clone", "yes" }
      clone.should be_a(FreeBSD::ZFS::Filesystem)
      clone = clone.as(FreeBSD::ZFS::Filesystem)
      clone.origin.should eq(snap.name)
      clone.clone?.should be_true
      clone["com.example:clone"].should eq("yes")
      File.read(File.join(clone.mounted_at.not_nil!, "data")).should eq("shared")
      snap.reload.clones.should eq([clone.name])

      clone.promote
      clone.clone?.should be_false
      zget("origin", fs.name).should eq("#{clone.name}@base")
      # fs is now the clone; demote back before cleanup
      fs.reload.promote
      fs.reload.clone?.should be_false
    end
  end

  it "holds and releases snapshots" do
    pending!("requires root") unless ZFS_ROOT
    with_test_fs("hold") do |fs|
      snap = fs.snapshot("keep")
      before = Time.utc
      snap.hold("backup")
      snap.hold_count.should eq(1)
      holds = snap.holds
      holds.keys.should eq(["backup"])
      holds["backup"].should be_close(before, 5.seconds)
      zcmd("zfs", "holds", "-H", snap.name).should contain("backup")

      expect_raises(FreeBSD::ZFS::ExistsError) { snap.hold("backup") }
      expect_raises(FreeBSD::ZFS::Error) { FreeBSD::ZFS.destroy(snap.name) }

      snap.release("backup")
      snap.holds.should be_empty
      expect_raises(FreeBSD::ZFS::Error) { snap.release("backup") }
      snap.destroy
      FreeBSD::ZFS.exists?("#{fs.name}@keep").should be_false
    end
  end

  it "defers destruction of a held snapshot" do
    pending!("requires root") unless ZFS_ROOT
    with_test_fs("defer") do |fs|
      snap = fs.snapshot("later")
      snap.hold("t")
      FreeBSD::ZFS.destroy(snap.name, defer: true)
      zget("defer_destroy", snap.name).should eq("on")
      FreeBSD::ZFS.snapshot!(snap.name).release("t")
      FreeBSD::ZFS.exists?(snap.name).should be_false
    end
  end

  it "sends and receives full and incremental streams" do
    pending!("requires root") unless ZFS_ROOT
    with_test_fs("send") do |fs|
      dir = fs.mounted_at || fail "not mounted"
      File.write(File.join(dir, "a"), "first")
      one = fs.snapshot("one")
      File.write(File.join(dir, "b"), "second")
      two = fs.snapshot("two")

      full = File.join(ZFS_TEST_DIR, "full_#{Random.rand(1_000_000)}.zfs")
      incr = File.join(ZFS_TEST_DIR, "incr_#{Random.rand(1_000_000)}.zfs")
      File.open(full, "w") { |file| one.send(file) }
      File.open(incr, "w") { |file| two.send(file, from: "@one", compressed: true) }
      File.size(full).should be > 0
      File.size(incr).should be > 0

      target = "#{fs.name}/restored"
      restored = File.open(full) { |file| FreeBSD::ZFS.receive(target, file, trusted_stream: true) }
      restored.name.should eq(target)
      FreeBSD::ZFS.exists?("#{target}@one").should be_true
      restored_dir = restored.as(FreeBSD::ZFS::Filesystem).mounted_at || fail "restore not mounted"
      File.read(File.join(restored_dir, "a")).should eq("first")
      File.exists?(File.join(restored_dir, "b")).should be_false

      # reading the files touched atime, so roll the target back (-F)
      File.open(incr) { |file| FreeBSD::ZFS.receive(target, file, force: true, trusted_stream: true) }
      FreeBSD::ZFS.exists?("#{target}@two").should be_true
      File.read(File.join(restored_dir, "b")).should eq("second")

      # The stream is a real zfs send stream: zfs receive accepts it.
      zcmd("sh", "-c", "/sbin/zfs receive -u #{fs.name}/viacli < #{full}")
      FreeBSD::ZFS.exists?("#{fs.name}/viacli@one").should be_true

      # Receiving an incremental onto a dataset without its base fails.
      expect_raises(FreeBSD::ZFS::Error) do
        File.open(incr) { |file| FreeBSD::ZFS.receive("#{fs.name}/nobase", file) }
      end
    end
  end

  it "sends through a pipe" do
    pending!("requires root") unless ZFS_ROOT
    with_test_fs("pipe") do |fs|
      snap = fs.snapshot("p")
      path = File.join(ZFS_TEST_DIR, "pipe_#{Random.rand(1_000_000)}.zfs")
      # zfs(8) reads the pipe in a child while the send writes it.
      File.open(path, "w") do |sink|
        reader, writer = IO.pipe
        process = Process.new("/bin/cat", input: reader, output: sink)
        reader.close
        snap.send(writer)
        writer.close
        process.wait.success?.should be_true
      end
      File.open(path) { |file| FreeBSD::ZFS.receive("#{fs.name}/frompipe", file, mount: false) }
      FreeBSD::ZFS.filesystem("#{fs.name}/frompipe").mounted?.should be_false
    end
  end

  it "delegates a filesystem to a jail" do
    pending!("requires root") unless ZFS_ROOT
    with_test_fs("jail") do |fs|
      child = FreeBSD::ZFS.create("#{fs.name}/jailed") do
        jailed
        mountpoint :none
      end
      jail = FreeBSD::Jail.create("crzfs_#{Process.pid}") do
        path "/"
        persist
        allow :mount, :mount_zfs
        enforce_statfs 1
      end
      begin
        child.as(FreeBSD::ZFS::Filesystem).jail(jail)
        listed = IO::Memory.new
        jail.run("/sbin/zfs", ["list", "-H", "-o", "name"], output: listed).success?.should be_true
        listed.to_s.lines.should contain(child.name)
        child.as(FreeBSD::ZFS::Filesystem).unjail(jail.jid)
      ensure
        jail.remove
      end
    end
  end
end
