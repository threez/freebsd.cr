require "./spec_helper"

# Root-only (CI): datasets in a throw-away file-backed pool, cross-checked
# against zfs(8).
describe "FreeBSD::ZFS datasets (root)" do
  it "opens the pool's root filesystem" do
    pending!("requires root") unless ZFS_ROOT
    FreeBSD::ZFS.available?.should be_true
    root = FreeBSD::ZFS.filesystem(ZFS_TEST_POOL)
    root.name.should eq(ZFS_TEST_POOL)
    root.kind.should eq(FreeBSD::ZFS::Kind::Filesystem)
    root.pool_name.should eq(ZFS_TEST_POOL)
    root.parent.should be_nil
    root.mountpoint.should eq("#{ZFS_TEST_DIR}/mnt")
    root.mounted_at.should eq("#{ZFS_TEST_DIR}/mnt")
    root.guid.to_s.should eq(zget("guid", ZFS_TEST_POOL))
    FreeBSD::ZFS.roots.map(&.name).should contain(ZFS_TEST_POOL)
    FreeBSD::ZFS.exists?(ZFS_TEST_POOL).should be_true
  end

  it "creates a filesystem with the DSL and reads its properties" do
    pending!("requires root") unless ZFS_ROOT
    name = test_dataset("dsl")
    fs = FreeBSD::ZFS.create name do
      compression :lz4
      quota "64M"
      atime false
      recordsize "64K"
      user "com.example:role", "web"
    end
    begin
      fs.should be_a(FreeBSD::ZFS::Filesystem)
      fs.name.should eq(name)
      fs.short_name.should eq(name.split('/').last)
      fs.parent.try(&.name).should eq(ZFS_TEST_POOL)
      fs.mounted?.should be_true
      Dir.exists?(fs.mountpoint).should be_true

      fs["compression"].should eq("lz4")
      fs["quota"].should eq("64M")
      fs.get("quota", parsable: true).should eq((64 * 1024 * 1024).to_s)
      fs.int("quota").should eq(64 * 1024 * 1024)
      fs["atime"].should eq("off")
      fs.int("recordsize").should eq(65536)
      fs["com.example:role"].should eq("web")
      fs.get("com.example:missing").should be_nil
      fs.get("origin").should be_nil

      zget("compression", name).should eq("lz4")
      zget("com.example:role", name).should eq("web")
      zget("used", name).should eq(fs.used.to_s)
      fs.created_at.to_unix.to_s.should eq(zget("creation", name))
      fs.createtxg.to_s.should eq(zget("createtxg", name))

      prop = fs.property("compression") || fail "no compression"
      prop.source.local?.should be_true
      fs.property("checksum").try(&.source.default?).should be_true
      fs.property("readonly").try(&.value).should eq("off")
      fs.property("used").try(&.source.none?).should be_true

      all = fs.properties
      all["compression"].value.should eq("lz4")
      all["com.example:role"].value.should eq("web")
      all.has_key?("volsize").should be_false
      fs.user_properties.keys.should eq(["com.example:role"])
      expect_raises(FreeBSD::ZFS::InvalidError, /invalid property/) { fs.get("bogus") }
    ensure
      fs.destroy
    end
    FreeBSD::ZFS.exists?(name).should be_false
    fs.closed?.should be_true
  end

  it "updates and inherits properties" do
    pending!("requires root") unless ZFS_ROOT
    with_test_fs("upd") do |fs|
      fs.set("compression", :zstd)
      fs["compression"].should eq("zstd")
      fs.update(atime: false, "com.example:tier": "gold")
      zget("atime", fs.name).should eq("off")
      zget("com.example:tier", fs.name).should eq("gold")
      fs.update do
        quota "1G"
        readonly
      end
      fs["quota"].should eq("1G")
      fs["readonly"].should eq("on")

      child = FreeBSD::ZFS.create("#{fs.name}/child")
      child.property("compression").try(&.inherited_from).should eq(fs.name)
      child.property("com.example:tier").try(&.source.inherited?).should be_true
      child.property("com.example:tier").try(&.inherited_from).should eq(fs.name)

      fs.inherit("compression")
      fs.property("compression").try(&.source.local?).should be_false
      fs.inherit("com.example:tier")
      fs.get("com.example:tier").should be_nil

      # Changes made elsewhere show after #reload.
      zcmd("zfs", "set", "com.example:ext=1", fs.name)
      fs.get("com.example:ext").should be_nil
      fs.reload.get("com.example:ext").should eq("1")
    end
  end

  it "rejects bad values before changing anything" do
    pending!("requires root") unless ZFS_ROOT
    with_test_fs("bad") do |fs|
      expect_raises(FreeBSD::ZFS::InvalidError, /compression/) do
        fs.update(atime: false, compression: :nope)
      end
      fs["atime"].should eq("on")
      expect_raises(FreeBSD::ZFS::Error) { fs.set("used", "1") }
    end
  end

  it "lists children and descendants like zfs list -r" do
    pending!("requires root") unless ZFS_ROOT
    with_test_fs("tree") do |fs|
      FreeBSD::ZFS.create("#{fs.name}/b")
      FreeBSD::ZFS.create("#{fs.name}/a/deep", parents: true)
      FreeBSD::ZFS.create_volume("#{fs.name}/vol", "16M", sparse: true)
      fs.snapshot("s1")

      fs.children.map(&.short_name).should eq(["a", "b", "vol"])
      fs.descendants.map(&.name).should eq(["#{fs.name}/a", "#{fs.name}/a/deep", "#{fs.name}/b", "#{fs.name}/vol"])

      listed = FreeBSD::ZFS.list(fs.name, snapshots: true).map(&.name)
      expected = zcmd("zfs", "list", "-H", "-o", "name", "-t", "all", "-r", "-s", "name", fs.name).lines
      listed.sort.should eq(expected.sort)
      listed.first.should eq(fs.name)
      listed[1].should eq("#{fs.name}@s1")
    end
  end

  it "creates volumes" do
    pending!("requires root") unless ZFS_ROOT
    with_test_fs("vols") do |fs|
      vol = FreeBSD::ZFS.create_volume("#{fs.name}/v", "32M", sparse: true) do
        volblocksize "16K"
        compression :lz4
      end
      vol.should be_a(FreeBSD::ZFS::Volume)
      vol.size.should eq(32 * 1024 * 1024)
      vol.int("volblocksize").should eq(16384)
      vol["refreservation"].should eq("none")
      vol.device.should eq("/dev/zvol/#{vol.name}")
      zget("volsize", vol.name).should eq((32 * 1024 * 1024).to_s)
      FreeBSD::ZFS.volume(vol.name).name.should eq(vol.name)
      expect_raises(FreeBSD::ZFS::TypeMismatchError) { FreeBSD::ZFS.filesystem(vol.name) }
    end
  end

  it "renames datasets" do
    pending!("requires root") unless ZFS_ROOT
    with_test_fs("ren") do |fs|
      child = FreeBSD::ZFS.create("#{fs.name}/old")
      child.rename("#{fs.name}/new")
      child.name.should eq("#{fs.name}/new")
      FreeBSD::ZFS.exists?("#{fs.name}/old").should be_false
      zget("name", "#{fs.name}/new").should eq("#{fs.name}/new")
      child.mounted?.should be_true
    end
  end

  it "mounts and unmounts filesystems" do
    pending!("requires root") unless ZFS_ROOT
    with_test_fs("mnt") do |fs|
      where = fs.mounted_at || fail "not mounted"
      File.write(File.join(where, "hello"), "world")
      fs.unmount
      fs.mounted?.should be_false
      File.exists?(File.join(where, "hello")).should be_false
      fs.mount
      File.read(File.join(where, "hello")).should eq("world")

      unmounted = FreeBSD::ZFS.create("#{fs.name}/later", mount: false)
      unmounted.mounted?.should be_false
      unmounted.mount("ro")
      unmounted.mounted?.should be_true
      zget("readonly", unmounted.name).should eq("on")
    end
  end

  it "destroys recursively" do
    pending!("requires root") unless ZFS_ROOT
    name = test_dataset("destroy")
    fs = FreeBSD::ZFS.create(name)
    FreeBSD::ZFS.create("#{name}/a/b", parents: true).snapshot("x")
    fs.snapshot("y")
    expect_raises(FreeBSD::ZFS::BusyError, /children/) { FreeBSD::ZFS.destroy(name) }
    fs.mounted?.should be_true
    FreeBSD::ZFS.destroy(name, recursive: true)
    FreeBSD::ZFS.exists?(name).should be_false
    zcmd("zfs", "list", "-H", "-o", "name", "-r", ZFS_TEST_POOL).should_not contain(name)
  end

  it "reports libzfs errors with zfs(8)'s messages" do
    pending!("requires root") unless ZFS_ROOT
    with_test_fs("err") do |fs|
      expect_raises(FreeBSD::ZFS::ExistsError, /already exists/) { FreeBSD::ZFS.create(fs.name) }
      expect_raises(FreeBSD::ZFS::NotFoundError) { FreeBSD::ZFS.open("#{fs.name}/missing") }
      FreeBSD::ZFS.open?("#{fs.name}/missing").should be_nil
      ex = expect_raises(FreeBSD::ZFS::Error, /cannot create/) { FreeBSD::ZFS.create("#{fs.name}/no/parent") }
      ex.op.should eq("zfs_create")
      ex.code.should_not be_nil
      expect_raises(FreeBSD::ZFS::InvalidError) { FreeBSD::ZFS.create("#{fs.name}/bad$name") }
    end
  end
end
