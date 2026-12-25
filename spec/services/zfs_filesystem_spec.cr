require "../zfs/spec_helper"
require "../privsep/spec_helper"
require "../../src/freebsd/services/zfs_filesystem"

private alias ZfSvc = FreeBSD::Services::ZfsFilesystem
private alias ZfApi = FreeBSD::Services::ZfsFilesystem::Api

private def zf_policy(base : String = "tank", max_datasets : Int32 = 8) : ZfSvc::Policy
  ZfSvc::Policy.new(prefix: "#{base}/jails", templates: "#{base}/templates", trash: "#{base}/trash",
    name: /[a-z][a-z0-9\-]{0,30}/, max_quota: "32M", max_datasets: max_datasets)
end

private def zf_client(policy : ZfSvc::Policy) : ZfApi::Client
  a, b = seqpacket_pair
  limits = FreeBSD::Privsep::Limits.new(error_budget: 1000, error_rate: 1000)
  FreeBSD::Privsep::Edge.new(b, peer: "main", local: "zfsfs", limits: limits, dispatcher: ZfSvc::Server.new(policy)).start
  ZfApi::Client.new(FreeBSD::Privsep::Edge.new(a, peer: "zfsfs", local: "main", limits: limits).start)
end

# The three datasets with a template `base@v1` that holds one file.
private def with_zf_datasets(max_datasets : Int32 = 8, &)
  base = "#{ZFS_TEST_POOL}/zf#{Random.rand(1_000_000)}"
  mountpoint = File.join(ZFS_TEST_DIR, "zf#{Random.rand(1_000_000)}")
  FreeBSD::ZFS.create(base, properties: {"mountpoint" => mountpoint})
  begin
    %w[jails templates trash templates/base].each { |name| FreeBSD::ZFS.create("#{base}/#{name}").close }
    File.write("#{mountpoint}/templates/base/release", "15.2")
    FreeBSD::ZFS.snapshot("#{base}/templates/base@v1").close
    with_trap_capture { |_traps| yield base, mountpoint, zf_client(zf_policy(base, max_datasets)) }
  ensure
    # clones first, then what they come from
    %w[jails trash templates].each do |name|
      FreeBSD::ZFS.open?("#{base}/#{name}").try(&.destroy(recursive: true, force_unmount: true)) rescue nil
    end
    FreeBSD::ZFS.open?(base).try(&.destroy(recursive: true, force_unmount: true))
  end
end

describe FreeBSD::Services::ZfsFilesystem do
  describe ZfSvc::Policy do
    it "validates the configuration" do
      ZfSvc::Policy.new(prefix: "tank/jails", templates: "tank/templates", trash: "tank/jails/trash").configured?.should be_true
      [{"/tank", "tank/t", "tank/x"}, {"tank/../x", "tank/t", "tank/x"}, {"tank/jails", "", "tank/x"},
       {"tank/jails", "tank/t", "other/trash"}, {"tank/jails", "tank/t", "tank/jails"}, {"tank/jails", "tank/t", "tank"},
       {"tank/jails", "tank/jails/t", "tank/x"}, {"tank/jails", "tank", "tank/x"}, {"tank/jails", "tank/t", "tank/t/x"}].each do |(prefix, templates, trash)|
        expect_raises(ArgumentError) { ZfSvc::Policy.new(prefix: prefix, templates: templates, trash: trash) }
      end
      expect_raises(ArgumentError) { ZfSvc::Policy.new(max_quota: "much") }
      expect_raises(ArgumentError) { ZfSvc::Policy.new(max_quota: "0") }
      expect_raises(ArgumentError) { ZfSvc::Policy.new(max_datasets: -1) }
    end

    it "builds datasets from checked names only" do
      policy = zf_policy
      policy.dataset!("web").should eq("tank/jails/web")
      policy.template!("base@v1").should eq("tank/templates/base@v1")
      policy.template!("15/base@v1").should eq("tank/templates/15/base@v1")
      ["", "Web", "a/b", "../x", "a@b", "a#b", "a\0", "a\n", "a" * 65].each do |bad|
        expect_raises(ZfApi::Invalid) { policy.dataset!(bad) }.reason.should eq("name")
      end
      ["", "base", "@v1", "base@", "../jails/web@v1", "/base@v1", "base@v1@v2", "base@../x", "base#v1"].each do |bad|
        expect_raises(ZfApi::Invalid) { policy.template!(bad) }.reason.should eq("template")
      end
      ["", "a b", "a/b", "a@b", ".."].each { |bad| expect_raises(ZfApi::Invalid) { policy.snapshot!(bad) } }
      # the trash below the prefix is no filesystem of its own
      nested = ZfSvc::Policy.new(prefix: "tank/jails", templates: "tank/t", trash: "tank/jails/trash", name: /[a-z]+/)
      expect_raises(ZfApi::Invalid) { nested.dataset!("trash") }
    end

    it "only accepts names it made itself in the trash" do
      policy = zf_policy
      trashed = policy.trash_name("web", Time.unix(1_700_000_000), "00c0ffee")
      trashed.should eq("web.1700000000.00c0ffee")
      policy.trashed!(trashed).should eq("tank/trash/web.1700000000.00c0ffee")
      ["web", "", "../jails/web.1.00c0ffee", "a/web.1.00c0ffee", "web.1.00c0ffee@x", "web.1.00c0ffee\n"].each do |bad|
        expect_raises(ZfApi::Invalid) { policy.trashed!(bad) }
      end
    end

    it "bounds the quota and the number of datasets" do
      policy = zf_policy
      policy.quota!("").should eq(32_u64 << 20)
      policy.quota!("8M").should eq(8_u64 << 20)
      expect_raises(ZfApi::LimitExceeded) { policy.quota!("33M") }.limit.should eq("quota")
      ["none", "0", "-1", "8M;"].each { |bad| expect_raises(ZfApi::Invalid) { policy.quota!(bad) } }
      policy.room!(7)
      expect_raises(ZfApi::LimitExceeded) { policy.room!(8) }.limit.should eq("datasets")
    end
  end

  describe ZfSvc::Server do
    it_on_capsicum "refuses everything while unconfigured" do
      with_trap_capture do |traps|
        client = zf_client(ZfSvc::Policy.new)
        expect_raises(ZfApi::Denied) { client.clone("base@v1", "web", "") }.reason.should eq("unconfigured")
        expect_raises(ZfApi::Denied) { client.trash("web") }
        expect_raises(ZfApi::Denied) { client.purge("web.1.00c0ffee") }
        expect_raises(ZfApi::Denied) { client.list }
        expect_raises(ZfApi::Denied) { client.usage }
        traps.none?.should be_true
      end
    end
  end

  describe "as root" do
    it "clones a template, changes the quota, snapshots, trashes and purges" do
      next unless ZFS_ROOT
      with_zf_datasets do |base, mountpoint, client|
        client.clone("base@v1", "web", "16M").should eq("#{mountpoint}/jails/web")
        File.read("#{mountpoint}/jails/web/release").should eq("15.2")
        zget("freebsd.cr:managed", "#{base}/jails/web").should eq("zfs-filesystem-service")
        expect_raises(ZfApi::Exists) { client.clone("base@v1", "web", "") }
        expect_raises(ZfApi::NotFound) { client.clone("base@nope", "api", "") }

        client.set_quota("web", "24M")
        entry = client.list.first
        {entry.name, entry.origin, entry.quota, entry.deleted_at}.should eq({"web", "#{base}/templates/base@v1", 24_u64 << 20, 0})
        client.usage.used.should be > 0

        client.snapshot("web", "before")
        client.destroy_snapshot("web", "before")
        expect_raises(ZfApi::NotFound) { client.destroy_snapshot("web", "before") }
        client.snapshot("web", "kept")

        # in use: nothing happens
        held = File.open("#{mountpoint}/jails/web/release")
        expect_raises(ZfApi::Busy) { client.trash("web") }
        held.close
        File.exists?("#{mountpoint}/jails/web/release").should be_true

        trashed = client.trash("web")
        FreeBSD::ZFS.exists?("#{base}/jails/web").should be_false
        entry = client.list.first
        {entry.name, entry.mountpoint}.should eq({trashed, ""})
        entry.deleted_at.should be_close(Time.utc.to_unix, 60)
        client.clone("base@v1", "web", "") # the name is free again
        client.purge(trashed)
        client.list.map(&.name).should eq(["web"])
        FreeBSD::ZFS.exists?("#{base}/templates/base@v1", FreeBSD::ZFS::Kind::Snapshot).should be_true
      end
    end

    it "promotes only between its own filesystems and purges nothing a clone needs" do
      next unless ZFS_ROOT
      with_zf_datasets do |base, _mountpoint, client|
        client.clone("base@v1", "web", "")
        expect_raises(ZfApi::Invalid) { client.promote("web") }.reason.should eq("a clone of a template")
        client.snapshot("web", "first")
        client.snapshot("web", "second")
        FreeBSD::ZFS.snapshot!("#{base}/jails/web@first").clone("#{base}/jails/copy",
          properties: {"freebsd.cr:managed" => "zfs-filesystem-service"}).close
        client.destroy_snapshot("web", "first") # deferred: the clone needs it
        FreeBSD::ZFS.exists?("#{base}/jails/web@first", FreeBSD::ZFS::Kind::Snapshot).should be_true
        trashed = client.trash("web")
        expect_raises(ZfApi::Busy) { client.purge(trashed) }
        FreeBSD::ZFS.exists?("#{base}/trash/#{trashed}@second", FreeBSD::ZFS::Kind::Snapshot).should be_true
        client.promote("copy")
        client.purge(trashed)
        client.list.map(&.name).should eq(["copy"])
      end
    end

    it "leaves datasets it did not create alone and stops at the limit" do
      next unless ZFS_ROOT
      with_zf_datasets(max_datasets: 3) do |base, _mountpoint, client|
        FreeBSD::ZFS.create("#{base}/jails/foreign").close
        FreeBSD::ZFS.create("#{base}/trash/foreign.1.00c0ffee").close
        client.list.should be_empty
        expect_raises(ZfApi::Denied) { client.trash("foreign") }.reason.should eq("unmanaged")
        expect_raises(ZfApi::Denied) { client.set_quota("foreign", "1M") }
        expect_raises(ZfApi::Denied) { client.snapshot("foreign", "x") }
        expect_raises(ZfApi::Denied) { client.purge("foreign.1.00c0ffee") }
        client.clone("base@v1", "web", "")
        expect_raises(ZfApi::LimitExceeded) { client.clone("base@v1", "api", "") }.limit.should eq("datasets")
        expect_raises(ZfApi::LimitExceeded) { client.snapshot("web", "x") }
      end
    end
  end
end
