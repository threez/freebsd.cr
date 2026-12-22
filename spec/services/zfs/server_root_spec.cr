require "../../zfs/spec_helper"
require "../../privsep/spec_helper"
require "../../../src/freebsd/services/zfs"

# Runs the ZFS service against the file-backed pool of spec/zfs/spec_helper.cr.
# Only with root on FreeBSD (CI); everything else self-skips.
private alias RSvc = FreeBSD::Services::Zfs
private alias RApi = FreeBSD::Services::Zfs::Api

private def root_client(prefix : String, **opts) : RApi::Client
  policy = RSvc::Policy.new(prefix: prefix, max_volume_size: "32M", max_datasets: 8,
    operations: RSvc::Policy::ALL_OPERATIONS + RSvc::Policy::SNAPSHOT_OPERATIONS + [RSvc::Policy::Op::Adopt])
  limits = FreeBSD::Privsep::Limits.new(error_budget: 1000, error_rate: 1000)
  a, b = seqpacket_pair
  FreeBSD::Privsep::Edge.new(b, peer: "main", local: "zfs", limits: limits, dispatcher: RSvc::Server.new(policy)).start
  RApi::Client.new(FreeBSD::Privsep::Edge.new(a, peer: "zfs", local: "main", limits: limits).start)
end

# A scratch parent dataset (never mounted) that is always destroyed again.
private def with_service_prefix(&)
  base = "#{ZFS_TEST_POOL}/svc#{Random.rand(1_000_000)}"
  FreeBSD::ZFS.create(base, mount: false)
  begin
    with_trap_capture do |_traps|
      yield base, root_client(base)
    end
  ensure
    if dataset = FreeBSD::ZFS.open?(base)
      dataset.destroy(recursive: true, force_unmount: true)
    end
  end
end

private def image_file(bytes : Int, fill : UInt8 = 0xA5_u8) : String
  path = File.join(ZFS_TEST_DIR, "svc_image_#{Random.rand(1_000_000)}.raw")
  File.write(path, Bytes.new(bytes, fill))
  path
end

describe FreeBSD::Services::Zfs::Server do
  it "creates a template from a descriptor, clones it and manages the lifecycle" do
    next unless ZFS_ROOT
    with_service_prefix do |base, client|
      image = image_file(1 << 20)
      File.open(image) do |fd|
        client.create_template_from("#{base}/tpl", "8M", "golden", fd)
      end
      zget("freebsd.cr:managed", "#{base}/tpl").should eq("zfs-service")
      zget("freebsd.cr:template", "#{base}/tpl").should eq("golden")
      zget("volmode", "#{base}/tpl").should eq("dev")
      zget("volsize", "#{base}/tpl").should eq((8 << 20).to_s)
      File.open("/dev/zvol/#{base}/tpl", "r", blocking: true) do |dev| # zvol cdevs reject fcntl(F_SETFL)
        buf = Bytes.new(4096)
        dev.read_fully(buf)
        buf.all? { |byte| byte == 0xA5_u8 }.should be_true
      end

      client.clone("#{base}/tpl", "#{base}/vm1", "16M")
      zget("volsize", "#{base}/vm1").should eq((16 << 20).to_s)
      zget("origin", "#{base}/vm1").should eq("#{base}/tpl@golden")
      File.exists?("/dev/zvol/#{base}/vm1").should be_true

      deps = client.dependents("#{base}/tpl")
      deps.should eq({"#{base}/tpl@golden" => ["#{base}/vm1"]})

      client.snapshot("#{base}/vm1", "before")
      zget("freebsd.cr:managed", "#{base}/vm1@before").should eq("zfs-service")
      client.snapshot("#{base}/vm1", "after")
      client.rollback_blockers("#{base}/vm1", "before").should be_empty

      client.grow("#{base}/vm1", "24M")
      zget("volsize", "#{base}/vm1").should eq((24 << 20).to_s)

      listing = client.list("")
      listing.map(&.name).should contain("#{base}/vm1")
      listing.find! { |entry| entry.name == "#{base}/vm1" }.managed.should be_true

      # the template has a clone: busy, nothing is removed
      expect_raises(RApi::Busy) { client.destroy("#{base}/tpl") }
      FreeBSD::ZFS.exists?("#{base}/tpl").should be_true

      client.destroy("#{base}/vm1@before")
      FreeBSD::ZFS.exists?("#{base}/vm1@before", FreeBSD::ZFS::Kind::Snapshot).should be_false
      client.destroy("#{base}/vm1")
      FreeBSD::ZFS.exists?("#{base}/vm1").should be_false
      client.destroy("#{base}/tpl")
      FreeBSD::ZFS.exists?("#{base}/tpl").should be_false
    end
  end

  it "rolls back, clones any snapshot, promotes, destroys deferred and reports snapshots and usage" do
    next unless ZFS_ROOT
    with_service_prefix do |base, client|
      client.create_template("#{base}/a", "8M", "golden")
      client.snapshot("#{base}/a", "before-upgrade")
      client.snapshot("#{base}/a", "later")

      infos = client.snapshots("#{base}/a")
      infos.map(&.name).should eq(["golden", "before-upgrade", "later"])
      infos.map(&.managed).should eq([false, true, true]) # the golden snapshot carries no marker
      infos.none?(&.defer_destroy).should be_true

      # a new VM from a snapshot of another one (not a template's golden snapshot)
      client.clone_snapshot("#{base}/a@before-upgrade", "#{base}/b", "16M")
      zget("origin", "#{base}/b").should eq("#{base}/a@before-upgrade")
      zget("volsize", "#{base}/b").should eq((16 << 20).to_s)
      zget("freebsd.cr:managed", "#{base}/b").should eq("zfs-service")
      client.snapshots("#{base}/a").find! { |info| info.name == "before-upgrade" }.clones.should eq(["#{base}/b"])

      # rolling back to "golden" would destroy a snapshot that has a clone
      client.rollback_blockers("#{base}/a", "golden").keys.should eq(["#{base}/a@before-upgrade"])
      expect_raises(RApi::Busy) { client.rollback("#{base}/a", "golden") }

      # deferred: the snapshot stays while b needs it
      client.destroy_deferred("#{base}/a@before-upgrade")
      client.snapshots("#{base}/a").find! { |info| info.name == "before-upgrade" }.defer_destroy.should be_true

      # rollback to the newest snapshot works, "later" has no clones
      client.rollback("#{base}/a", "later")
      client.snapshot("#{base}/a", "newest")
      client.rollback("#{base}/a", "later")
      client.snapshots("#{base}/a").map(&.name).should eq(["golden", "before-upgrade", "later"])

      # deleting a: b takes the snapshots over, the deferred one goes with b's origin link
      client.promote("#{base}/b")
      zget("origin", "#{base}/a").should eq("#{base}/b@before-upgrade")
      expect_raises(RApi::Invalid) { client.promote("#{base}/b") }.reason.should eq("not a clone")

      usage = client.usage("#{base}/b")
      usage.used.should be > 0
      pool = client.usage("")
      pool.available.should be > 0
    end
  end

  it "answers exists without an error and stays silent about misses" do
    next unless ZFS_ROOT
    with_service_prefix do |base, client|
      client.exists("#{base}/t").should be_false
      client.create_template("#{base}/t", "1M", "golden")
      client.exists("#{base}/t").should be_true
      client.exists("#{base}/t@golden").should be_true
      client.exists("#{base}/t@nope").should be_false
      zcmd("zfs", "create", "-V", "1M", "#{base}/foreign")
      client.exists("#{base}/foreign").should be_false # not managed
      expect_raises(RApi::Denied) { client.exists("#{base}-other/t") }
      expect_raises(RApi::NotFound) { client.snapshots("#{base}/missing") }
    end
  end

  it "adopts volumes that existed before the service" do
    next unless ZFS_ROOT
    with_service_prefix do |base, client|
      zcmd("zfs", "create", "-V", "8M", "#{base}/old")
      expect_raises(RApi::Denied) { client.snapshot("#{base}/old", "s") }.reason.should eq("unmanaged")
      client.adopt("#{base}/old")
      zget("freebsd.cr:managed", "#{base}/old").should eq("zfs-service")
      client.snapshot("#{base}/old", "s")
      FreeBSD::ZFS.create("#{base}/fs", mount: false)
      expect_raises(RApi::Denied) { client.adopt("#{base}/fs") }.reason.should eq("kind")
      expect_raises(RApi::NotFound) { client.adopt("#{base}/missing") }
    end
  end

  it "refuses to shrink, to exceed the limits and to touch datasets it did not create" do
    next unless ZFS_ROOT
    with_service_prefix do |base, client|
      client.create_template("#{base}/tpl", "8M", "golden")
      expect_raises(RApi::Invalid) { client.grow("#{base}/tpl", "4M") }
      expect_raises(RApi::LimitExceeded) { client.grow("#{base}/tpl", "64M") }
      expect_raises(RApi::LimitExceeded) { client.clone("#{base}/tpl", "#{base}/big", "64M") }
      expect_raises(RApi::Exists) { client.create_template("#{base}/tpl", "8M", "golden") }

      # a volume made behind the service's back has no marker
      zcmd("zfs", "create", "-V", "8M", "#{base}/foreign")
      expect_raises(RApi::Denied) { client.destroy("#{base}/foreign") }.reason.should eq("unmanaged")
      expect_raises(RApi::Denied) { client.grow("#{base}/foreign", "16M") }.reason.should eq("unmanaged")
      expect_raises(RApi::Denied) { client.snapshot("#{base}/foreign", "s") }.reason.should eq("unmanaged")
      expect_raises(RApi::Denied) { client.clone("#{base}/foreign", "#{base}/c", "") }.reason.should eq("unmanaged")
      FreeBSD::ZFS.exists?("#{base}/foreign").should be_true

      # a filesystem is never handled
      FreeBSD::ZFS.create("#{base}/fs", mount: false)
      expect_raises(RApi::Denied) { client.destroy("#{base}/fs") }.reason.should eq("kind")
      FreeBSD::ZFS.exists?("#{base}/fs").should be_true

      expect_raises(RApi::NotFound) { client.destroy("#{base}/missing") }
    end
  end

  it "destroys the half-made template when the image is larger than the volume" do
    next unless ZFS_ROOT
    with_service_prefix do |base, client|
      File.open(image_file(2 << 20)) do |fd|
        expect_raises(RApi::LimitExceeded) { client.create_template_from("#{base}/small", "1M", "golden", fd) }.limit.should eq("image_size")
      end
      FreeBSD::ZFS.exists?("#{base}/small").should be_false
    end
  end

  it "stops at the dataset limit (volumes and snapshots count)" do
    next unless ZFS_ROOT
    with_service_prefix do |base, client|
      client.create_template("#{base}/t", "1M", "golden") # volume + snapshot + the prefix itself = 3
      client.snapshot("#{base}/t", "a")                   # 4
      client.snapshot("#{base}/t", "b")                   # 5
      client.snapshot("#{base}/t", "c")                   # 6
      client.snapshot("#{base}/t", "d")                   # 7
      client.snapshot("#{base}/t", "e")                   # 8
      expect_raises(RApi::LimitExceeded) { client.snapshot("#{base}/t", "f") }.limit.should eq("datasets")
    end
  end
end
