require "../../zfs/spec_helper"
require "../../privsep/spec_helper"
require "../../../src/freebsd/services/zfs"

# Branch-level specs of the ZFS service against the file-backed pool of
# spec/zfs/spec_helper.cr (root on FreeBSD only, everything else skips):
# volumes the service did not make, state it must not follow, kernel-side
# failures mapped to declared errors, and concurrent requests at the limit.
private alias ZrSvc = FreeBSD::Services::Zfs
private alias ZrApi = FreeBSD::Services::Zfs::Api

private def zr_client(prefix : String, max_volume_size : String = "32M", max_datasets : Int32 = 8) : {ZrApi::Client, ZrSvc::Server}
  policy = ZrSvc::Policy.new(prefix: prefix, max_volume_size: max_volume_size, max_datasets: max_datasets,
    operations: ZrSvc::Policy::ALL_OPERATIONS + ZrSvc::Policy::SNAPSHOT_OPERATIONS + [ZrSvc::Policy::Op::Adopt])
  limits = FreeBSD::Privsep::Limits.new(error_budget: 10000, error_rate: 10000)
  server = ZrSvc::Server.new(policy)
  a, b = seqpacket_pair
  FreeBSD::Privsep::Edge.new(b, peer: "main", local: "zfs", limits: limits, dispatcher: server).start
  {ZrApi::Client.new(FreeBSD::Privsep::Edge.new(a, peer: "zfs", local: "main", limits: limits).start), server}
end

# A scratch prefix (never mounted) and a name outside it, both destroyed again
# (the outside names are listed in *outside* and go first).
private def with_zr_prefix(max_volume_size : String = "32M", max_datasets : Int32 = 8, &)
  tag = Random.rand(1_000_000)
  base = "#{ZFS_TEST_POOL}/zr#{tag}"
  outside = [] of String
  FreeBSD::ZFS.create(base, mount: false)
  begin
    with_trap_capture do |_traps|
      client, server = zr_client(base, max_volume_size, max_datasets)
      yield base, client, server, "#{ZFS_TEST_POOL}/zrout#{tag}", outside
    end
  ensure
    outside.reverse_each { |name| Process.run("/sbin/zfs", ["destroy", "-rf", name]) }
    if dataset = FreeBSD::ZFS.open?(base)
      dataset.destroy(recursive: true, force_unmount: true)
    end
  end
end

describe "FreeBSD::Services::Zfs (root paths)" do
  it "never clones a volume that has no usable template marker" do
    next unless ZFS_ROOT
    with_zr_prefix do |base, client, _server, _out, _outside|
      # adopted, but made behind the service's back: no template property at all
      zcmd("zfs", "create", "-V", "4M", "#{base}/plain")
      client.adopt("#{base}/plain")
      expect_raises(ZrApi::Denied) { client.clone("#{base}/plain", "#{base}/c1", "") }.reason.should eq("unmanaged")
      # the marker is only inherited from the parent, not set on the volume itself
      zcmd("zfs", "set", "freebsd.cr:template=golden", base)
      expect_raises(ZrApi::Denied) { client.clone("#{base}/plain", "#{base}/c2", "") }.reason.should eq("unmanaged")
      # a marker that is no snapshot name is not followed
      zcmd("zfs", "set", "freebsd.cr:template=a b", "#{base}/plain")
      expect_raises(ZrApi::Denied) { client.clone("#{base}/plain", "#{base}/c3", "") }.reason.should eq("unmanaged")
      zcmd("zfs", "set", "freebsd.cr:template=../x", "#{base}/plain")
      expect_raises(ZrApi::Denied) { client.clone("#{base}/plain", "#{base}/c4", "") }.reason.should eq("unmanaged")
      %w[c1 c2 c3 c4].each { |name| FreeBSD::ZFS.exists?("#{base}/#{name}").should be_false }
    end
  end

  it "refuses to clone what is larger than the size limit, and clones a snapshot at its own size" do
    next unless ZFS_ROOT
    with_zr_prefix do |base, client, _server, _out, _outside|
      # a managed template of 64M under a 32M limit
      zcmd("zfs", "create", "-V", "64M", "-o", "freebsd.cr:managed=zfs-service", "-o", "freebsd.cr:template=golden", "#{base}/big")
      zcmd("zfs", "snapshot", "#{base}/big@golden")
      expect_raises(ZrApi::LimitExceeded) { client.clone("#{base}/big", "#{base}/c", "") }.limit.should eq("volume_size")
      expect_raises(ZrApi::LimitExceeded) { client.clone_snapshot("#{base}/big@golden", "#{base}/c", "") }.limit.should eq("volume_size")
      FreeBSD::ZFS.exists?("#{base}/c").should be_false

      # the same volume size as its origin, when no size is asked for
      client.create_template("#{base}/small", "8M", "golden")
      client.clone_snapshot("#{base}/small@golden", "#{base}/c", "")
      zget("volsize", "#{base}/c").should eq((8 << 20).to_s)
    end
  end

  it "promotes only clones whose origin is the service's own" do
    next unless ZFS_ROOT
    with_zr_prefix do |base, client, _server, foreign, outside|
      # origin outside the prefix
      outside << foreign
      zcmd("zfs", "create", "-V", "4M", foreign)
      zcmd("zfs", "snapshot", "#{foreign}@s")
      zcmd("zfs", "clone", "-o", "freebsd.cr:managed=zfs-service", "#{foreign}@s", "#{base}/c")
      expect_raises(ZrApi::Denied) { client.promote("#{base}/c") }.reason.should eq("prefix")
      zget("origin", "#{base}/c").should eq("#{foreign}@s")

      # origin inside the prefix but not managed
      zcmd("zfs", "create", "-V", "4M", "#{base}/foreign")
      zcmd("zfs", "snapshot", "#{base}/foreign@s")
      zcmd("zfs", "clone", "-o", "freebsd.cr:managed=zfs-service", "#{base}/foreign@s", "#{base}/d")
      expect_raises(ZrApi::Denied) { client.promote("#{base}/d") }.reason.should eq("unmanaged")
      zget("origin", "#{base}/d").should eq("#{base}/foreign@s")
    end
  end

  it "does not report clones outside the prefix" do
    next unless ZFS_ROOT
    with_zr_prefix do |base, client, _server, foreign, outside|
      client.create_template("#{base}/t", "4M", "golden")
      client.clone("#{base}/t", "#{base}/inside", "")
      outside << foreign
      zcmd("zfs", "clone", "#{base}/t@golden", foreign)
      client.dependents("#{base}/t").should eq({"#{base}/t@golden" => ["#{base}/inside"]})
      client.snapshots("#{base}/t").find! { |info| info.name == "golden" }.clones.should eq(["#{base}/inside"])
      # only an outside clone: the snapshot is left out entirely
      client.destroy("#{base}/inside")
      client.dependents("#{base}/t").should be_empty
      client.snapshots("#{base}/t").find! { |info| info.name == "golden" }.clones.should be_empty
    end
  end

  it "answers Busy for a volume that is in use and never leaves it half-destroyed" do
    next unless ZFS_ROOT
    with_zr_prefix do |base, client, _server, _out, _outside|
      client.create_template("#{base}/t", "4M", "golden")
      client.clone("#{base}/t", "#{base}/vm", "")
      File.open("/dev/zvol/#{base}/vm", "r", blocking: true) do |_device|
        expect_raises(ZrApi::Busy) { client.destroy("#{base}/vm") }.name.should eq("#{base}/vm")
      end
      FreeBSD::ZFS.exists?("#{base}/vm").should be_true
      client.destroy("#{base}/vm")
      FreeBSD::ZFS.exists?("#{base}/vm").should be_false
    end
  end

  it "maps what libzfs refuses (no space) to Failed without the libzfs text" do
    next unless ZFS_ROOT
    with_zr_prefix("400M") do |base, client, _server, _foreign, _outside|
      client.create_template("#{base}/t", "4M", "golden")
      # fill the pool: a sparse volume written until the pool says no
      zcmd("zfs", "create", "-s", "-V", "1G", "-o", "volmode=dev", "-o", "compression=off", "#{base}/hog")
      Process.run("/bin/dd", ["if=/dev/urandom", "of=/dev/zvol/#{base}/hog", "bs=1m"], error: Process::Redirect::Close)
      zget("available", base).to_i64.should be < (2 << 20)
      image = File.join(ZFS_TEST_DIR, "svc_nospace.raw")
      File.write(image, Bytes.new(4 << 20, 0x5A_u8))
      File.open(image) do |fd|
        ex = expect_raises(ZrApi::Failed) { client.create_template_from("#{base}/huge", "64M", "golden", fd) }
        ex.operation.should eq("create_template")
        ex.message.to_s.should_not contain(base)
      end
      FreeBSD::ZFS.exists?("#{base}/huge").should be_false
      expect_raises(ZrApi::Failed) { client.snapshot("#{base}/t", "full") }.operation.should eq("snapshot")
      File.delete?(image)
    end
  end

  it "rejects invalid requests against real datasets with the declared errors" do
    next unless ZFS_ROOT
    with_zr_prefix do |base, client, _server, _out, _outside|
      client.create_template("#{base}/t", "4M", "golden")
      expect_raises(ZrApi::NotFound) { client.rollback("#{base}/t", "nope") }
      expect_raises(ZrApi::NotFound) { client.destroy("#{base}/t@nope") }
      expect_raises(ZrApi::NotFound) { client.destroy_deferred("#{base}/t@nope") }
      expect_raises(ZrApi::NotFound) { client.clone_snapshot("#{base}/t@nope", "#{base}/c", "") }
      expect_raises(ZrApi::NotFound) { client.usage("#{base}/missing") }
      expect_raises(ZrApi::Denied) { client.usage("#{base}-other") }.reason.should eq("prefix")
      client.usage(base).used.should be >= 0
      expect_raises(ZrApi::Exists) { client.snapshot("#{base}/t", "golden") }
      expect_raises(ZrApi::Exists) { client.clone("#{base}/t", "#{base}/t", "") }
      client.exists("#{base}/t@golden").should be_true
      client.exists("#{base}/missing@golden").should be_false
      listing = client.list(base)
      listing.map(&.name).should contain("#{base}/t")
      expect_raises(ZrApi::Denied) { client.list("#{base}-other") }.reason.should eq("prefix")
      expect_raises(ZrApi::Invalid) { client.list("#{base}/../x") }.reason.should eq("name")
      expect_raises(ZrApi::Invalid) { client.exists("#{base}/t@a@b") }
    end
  end

  it "never goes over the dataset limit when snapshots are requested concurrently" do
    next unless ZFS_ROOT
    with_zr_prefix do |base, client, server, _out, _outside|
      client.create_template("#{base}/t", "1M", "golden") # prefix + volume + snapshot = 3 of 8
      results = Channel(Bool).new
      12.times do |i|
        spawn do
          client.snapshot("#{base}/t", "s#{i}")
          results.send(true)
        rescue ZrApi::LimitExceeded
          results.send(false)
        end
      end
      made = 12.times.count { results.receive }
      made.should eq(5)
      client.snapshots("#{base}/t").size.should eq(6)
      server.policy.max_datasets.should eq(8)
    end
  end
end
