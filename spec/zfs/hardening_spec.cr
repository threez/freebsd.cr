require "./spec_helper"

# Parameter building for receive and import: pure, no /dev/zfs needed. What
# libzfs then does with the parameters (mount, apply, refuse) is shown only
# by the root specs (snapshot_root_spec, pool_root_spec).
describe "FreeBSD::ZFS hardening" do
  describe "receive_plan" do
    it "does not mount and ignores mountpoint, sharing and jailed of an untrusted stream" do
      plan = FreeBSD::ZFS.receive_plan
      plan.mount.should be_false
      plan.excluded.should eq(["mountpoint", "sharenfs", "sharesmb", "jailed"])
      plan.overrides.should eq([{"setuid", "off"}, {"devices", "off"}])
    end

    it "keeps the zfs(8) behaviour for a trusted stream" do
      plan = FreeBSD::ZFS.receive_plan(trusted_stream: true)
      plan.mount.should be_true
      plan.excluded.should be_empty
      plan.overrides.should be_empty
    end

    it "lets explicit options win" do
      FreeBSD::ZFS.receive_plan(mount: true).mount.should be_true
      FreeBSD::ZFS.receive_plan(trusted_stream: true, mount: false).mount.should be_false
      plan = FreeBSD::ZFS.receive_plan({"mountpoint" => "/restore", "setuid" => "on"}, exclude: ["quota"])
      plan.excluded.should eq(["sharenfs", "sharesmb", "jailed", "quota"])
      plan.overrides.should eq([{"devices", "off"}, {"mountpoint", "/restore"}, {"setuid", "on"}])
    end

    it "refuses NUL bytes" do
      expect_raises(ArgumentError) { FreeBSD::ZFS.receive_plan({"compression" => "lz4\0x"}) }
      expect_raises(ArgumentError) { FreeBSD::ZFS.receive_plan(exclude: ["a\0b"]) }
    end
  end

  describe "Pool.import_plan" do
    it "imports an untrusted pool without cache file and without mounting" do
      plan = FreeBSD::ZFS::Pool.import_plan
      plan.mount.should be_false
      plan.properties.should eq([{"cachefile", "none"}])
    end

    it "mounts below an altroot with nosuid" do
      plan = FreeBSD::ZFS::Pool.import_plan(altroot: "/mnt/x", readonly: true)
      plan.mount.should be_true
      plan.mount_options.should eq("nosuid")
      plan.properties.should eq([{"altroot", "/mnt/x"}, {"cachefile", "none"}, {"readonly", "on"}])
    end

    it "refuses to mount at the pool's own mountpoints unless trusted" do
      expect_raises(ArgumentError, /altroot/) { FreeBSD::ZFS::Pool.import_plan(mount: true) }
      plan = FreeBSD::ZFS::Pool.import_plan(trusted: true)
      plan.mount.should be_true
      plan.mount_options.should be_nil
      plan.properties.should be_empty
      FreeBSD::ZFS::Pool.import_plan(altroot: "/mnt/x", mount: false).mount.should be_false
    end

    it "lets caller properties win and refuses NUL bytes" do
      plan = FreeBSD::ZFS::Pool.import_plan(altroot: "/mnt/x", properties: {"cachefile" => "/tmp/c"})
      plan.properties.should contain({"cachefile", "/tmp/c"})
      plan.properties.count { |name, _| name == "cachefile" }.should eq(1)
      expect_raises(ArgumentError) { FreeBSD::ZFS::Pool.import_plan(altroot: "/mnt\0/etc") }
    end
  end

  describe "pool create" do
    it "refuses '..' and NUL in device names, and lists the leaf paths" do
      expect_raises(FreeBSD::ZFS::InvalidError) { FreeBSD::ZFS::PoolSpec.new.vdev("../etc/x") }
      expect_raises(FreeBSD::ZFS::InvalidError) { FreeBSD::ZFS::PoolSpec.new.mirror("ada1", "a/../b") }
      expect_raises(FreeBSD::ZFS::InvalidError) { FreeBSD::ZFS::PoolSpec.new.vdev("ada1\0/etc") }
      spec = FreeBSD::ZFS::PoolSpec.new
      spec.mirror("ada1", "gpt/two").spare("ada3")
      spec.device_paths.should eq(["/dev/ada1", "/dev/gpt/two", "/dev/ada3"])
    end
  end

  it "refuses a NUL byte in names handed to libzfs" do
    expect_raises(ArgumentError) { FreeBSD::ZFS.check_no_nul!("tank/a\0b") }
    FreeBSD::ZFS.check_no_nul!("tank/a").should eq("tank/a")
  end
end
