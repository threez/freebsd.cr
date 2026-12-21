require "./spec_helper"

# Root-only (CI): pools, cross-checked against zpool(8).
describe "FreeBSD::ZFS::Pool (root)" do
  it "lists and opens pools" do
    pending!("requires root") unless ZFS_ROOT
    FreeBSD::ZFS::Pool.all.map(&.name).should contain(ZFS_TEST_POOL)
    pool = FreeBSD::ZFS::Pool.open(ZFS_TEST_POOL)
    pool.name.should eq(ZFS_TEST_POOL)
    pool.health.should eq("ONLINE")
    pool.online?.should be_true
    pool.state.should eq("ONLINE")
    pool.guid.to_s.should eq(zcmd("zpool", "get", "-H", "-p", "-o", "value", "guid", ZFS_TEST_POOL).chomp)
    pool.size.should be > 0
    (pool.allocated + pool.free).should be <= pool.size
    pool.capacity.should be >= 0
    pool.readonly?.should be_false
    pool.altroot.should be_nil
    pool.root.name.should eq(ZFS_TEST_POOL)
    pool["health"].should eq("ONLINE")
    pool.property("autoexpand").try(&.source.default?).should be_true
    pool.properties["health"].value.should eq("ONLINE")
    pool.get("feature@async_destroy").should_not be_nil
    expect_raises(FreeBSD::ZFS::InvalidError) { pool.get("bogus") }

    FreeBSD::ZFS::Pool.exists?(ZFS_TEST_POOL).should be_true
    FreeBSD::ZFS::Pool.open?("crzfs_missing").should be_nil
    expect_raises(FreeBSD::ZFS::NotFoundError) { FreeBSD::ZFS::Pool.open("crzfs_missing") }
    FreeBSD::ZFS.open(ZFS_TEST_POOL).pool.name.should eq(ZFS_TEST_POOL)
  end

  it "sets pool properties" do
    pending!("requires root") unless ZFS_ROOT
    pool = FreeBSD::ZFS::Pool.open(ZFS_TEST_POOL)
    pool.set("comment", "crystal spec")
    pool.refresh["comment"].should eq("crystal spec")
    zcmd("zpool", "get", "-H", "-o", "value", "comment", ZFS_TEST_POOL).chomp.should eq("crystal spec")
    pool.set("com.example:owner", "spec")
    pool.refresh.get("com.example:owner").should eq("spec")
    expect_raises(FreeBSD::ZFS::Error) { pool.set("health", "OFFLINE") }
  end

  it "reads the vdev tree" do
    pending!("requires root") unless ZFS_ROOT
    tree = FreeBSD::ZFS::Pool.open(ZFS_TEST_POOL).vdevs
    tree.type.should eq("root")
    tree.name.should eq(ZFS_TEST_POOL)
    tree.state.should eq("ONLINE")
    tree.children.size.should eq(1)
    leaf = tree.children.first
    leaf.type.should eq("file")
    leaf.path.should eq(File.join(ZFS_TEST_DIR, "main.img"))
    leaf.state.should eq("ONLINE")
    leaf.read_errors.should eq(0)
    tree.leaves.should eq([leaf])
  end

  it "scrubs" do
    pending!("requires root") unless ZFS_ROOT
    pool = FreeBSD::ZFS::Pool.open(ZFS_TEST_POOL)
    pool.scrub
    status = nil
    50.times do
      status = pool.refresh.scan
      break if status.try(&.finished?)
      sleep 100.milliseconds
    end
    status = status || fail "no scan status"
    status.function.scrub?.should be_true
    status.finished?.should be_true
    status.errors.should eq(0)
    status.started_at.should_not be_nil
    zcmd("zpool", "status", ZFS_TEST_POOL).should contain("scrub repaired")
  end

  it "creates, exports, imports and destroys a mirrored pool" do
    pending!("requires root") unless ZFS_ROOT
    name = "crzfsm#{Process.pid}"
    dir = File.join(ZFS_TEST_DIR, "mirror")
    Dir.mkdir_p(dir)
    disks = %w[m1.img m2.img].map do |file|
      path = File.join(dir, file)
      zcmd("truncate", "-s", "128m", path)
      path
    end
    pool = FreeBSD::ZFS::Pool.create name do
      mirror disks[0], disks[1]
      comment "mirror spec"
      mountpoint "#{ZFS_TEST_DIR}/#{name}"
      filesystem do
        compression :lz4
        user "com.example:made-by", "crystal"
      end
    end
    begin
      pool.name.should eq(name)
      pool.health.should eq("ONLINE")
      pool["comment"].should eq("mirror spec")
      top = pool.vdevs.children
      top.size.should eq(1)
      top[0].type.should eq("mirror")
      top[0].name.should eq("mirror-0")
      top[0].children.map(&.path).should eq(disks)
      zcmd("zpool", "status", name).should contain("mirror-0")

      root = pool.root
      root["compression"].should eq("lz4")
      root["com.example:made-by"].should eq("crystal")
      root.mounted_at.should eq("#{ZFS_TEST_DIR}/#{name}")
      File.write(File.join(root.mountpoint, "marker"), "kept")
      guid = pool.guid

      pool.export
      FreeBSD::ZFS::Pool.exists?(name).should be_false
      found = FreeBSD::ZFS::Pool.importable([dir]).find { |entry| entry.name == name } || fail "not importable"
      found.guid.should eq(guid)
      found.state.should eq("EXPORTED")
      found.health.should eq("ONLINE")

      renamed = "#{name}r"
      pool = FreeBSD::ZFS::Pool.import(guid, [dir], new_name: renamed, trusted: true)
      pool.name.should eq(renamed)
      pool.guid.should eq(guid)
      FreeBSD::ZFS.filesystem(renamed).mounted?.should be_true
      File.read(File.join(FreeBSD::ZFS.filesystem(renamed).mountpoint, "marker")).should eq("kept")

      pool.export
      pool = FreeBSD::ZFS::Pool.import(renamed, [dir], mount: false)
      FreeBSD::ZFS.filesystem(renamed).mounted?.should be_false
      expect_raises(FreeBSD::ZFS::NotFoundError) { FreeBSD::ZFS::Pool.import("crzfs_nothere", [dir]) }
    ensure
      pool.destroy unless pool.closed?
    end
    FreeBSD::ZFS::Pool.exists?(name).should be_false
    FreeBSD::ZFS::Pool.exists?("#{name}r").should be_false
    FreeBSD::ZFS::Pool.importable([dir], destroyed: true).map(&.name).should contain("#{name}r")
  end

  it "rejects bad pool configurations" do
    pending!("requires root") unless ZFS_ROOT
    expect_raises(FreeBSD::ZFS::InvalidError, /at least one vdev/) do
      FreeBSD::ZFS::Pool.create("crzfs_empty") { comment "x" }
    end
    expect_raises(FreeBSD::ZFS::Error) do
      FreeBSD::ZFS::Pool.create("crzfs_bad") { vdev "/nonexistent/disk.img" }
    end
    FreeBSD::ZFS::Pool.exists?("crzfs_bad").should be_false
  end
end
