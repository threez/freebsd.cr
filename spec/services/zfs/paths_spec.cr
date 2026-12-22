require "../../spec_helper"
require "../../privsep/spec_helper"
require "../../../src/freebsd/services/zfs"

# Branch-level specs of the ZFS service that need no pool: configuration
# edges, hostile names and sizes, and the checks that come before libzfs.
private alias ZpSvc = FreeBSD::Services::Zfs
private alias ZpApi = FreeBSD::Services::Zfs::Api

private def zp_policy(**options) : ZpSvc::Policy
  defaults = {prefix: "tank/vm", max_volume_size: "10G", max_datasets: 3, operations: ZpSvc::Policy::ALL_OPERATIONS}
  ZpSvc::Policy.new(**defaults.merge(options))
end

describe "FreeBSD::Services::Zfs (paths)" do
  describe ZpSvc::Policy do
    it "accepts an empty or numeric size limit and refuses a negative one" do
      ZpSvc::Policy.new(prefix: "tank/vm", max_volume_size: "").max_volume_size.should eq(0)
      ZpSvc::Policy.new(prefix: "tank/vm", max_volume_size: 1 << 20).max_volume_size.should eq(1_u64 << 20)
      expect_raises(ArgumentError) { ZpSvc::Policy.new(prefix: "tank/vm", max_volume_size: -1) }
      expect_raises(ArgumentError) { ZpSvc::Policy.new(prefix: "tank/vm", max_volume_size: "lots") }
      expect_raises(ArgumentError) { ZpSvc::Policy.new(prefix: "tank/vm", max_datasets: -1) }
      expect_raises(ArgumentError) { ZpSvc::Policy.new(prefix: "tank/vm@s") }
      expect_raises(ArgumentError) { ZpSvc::Policy.new(prefix: "") }
    end

    it "has no listing root without a prefix" do
      expect_raises(ZpApi::Denied) { ZpSvc::Policy.new.listing_root!("") }.reason.should eq("unconfigured")
      expect_raises(ZpApi::Denied) { ZpSvc::Policy.new.listing_root!("tank/vm") }.reason.should eq("unconfigured")
    end

    it "limits sizes exactly and counts datasets exactly" do
      policy = zp_policy
      policy.size!("10G").should eq(10_u64 << 30)
      expect_raises(ZpApi::LimitExceeded) { policy.size!("10737418241") }.limit.should eq("volume_size") # one byte over
      policy.size!("10737418240").should eq(10_u64 << 30)
      policy.room!(2)
      expect_raises(ZpApi::LimitExceeded) { policy.room!(3) }.limit.should eq("datasets")
      expect_raises(ZpApi::LimitExceeded) { policy.room!(4) }
      expect_raises(ZpApi::LimitExceeded) { zp_policy(max_datasets: 0).room!(0) }
    end

    it "parses sizes at the edges and refuses the tricks" do
      ZpSvc::Policy.parse_size("18446744073709551615").should eq(UInt64::MAX)
      ZpSvc::Policy.parse_size("15E").should eq(15_u64 << 60)
      ZpSvc::Policy.parse_size("0.5K").should eq(512)
      ZpSvc::Policy.parse_size("1.5g").should eq(3_u64 << 29)
      ZpSvc::Policy.parse_size("2GiB").should eq(2_u64 << 30)
      ZpSvc::Policy.parse_size("2gb").should eq(2_u64 << 30)
      ZpSvc::Policy.parse_size("1.0").should eq(1) # a zero fraction of a byte is fine
      ["18446744073709551616", "16E", "99999999999999999999E", "0", "0G", "0.0G", "1.5", "1.", ".5G", "1.G", "1e3",
       "20 G", " 20G", "20G\n", "20G\0", "+1G", "-1G", "1GG", "1Z", "1.1234567890123G", "123456789012345678901", "", "G", "0x10"].each do |text|
        expect_raises(ZpApi::Invalid) { ZpSvc::Policy.parse_size(text) }.reason.should eq("size")
      end
    end

    it "refuses hostile dataset and snapshot names at the length edge" do
      policy = zp_policy
      name = "tank/vm/" + "a" * 192 # exactly 200 bytes
      name.bytesize.should eq(200)
      policy.dataset!(name).should eq(name)
      expect_raises(ZpApi::Invalid) { policy.dataset!(name + "a") }.reason.should eq("name")
      ["tank/vm/a\n", "tank/vm/a\0", "tank/vm/a b", "tank/vm/a\tb", "tank/vm//a", "tank/vm/a/", "/tank/vm/a", "tank/vm/./a",
       "tank/vm/a%x", "tank/vm/a\\b", "tank/vm/-a/..", "tank/vm/a@s", "tank/vm/a#s", "tank/vm/é"].each do |text|
        expect_raises(ZpApi::Invalid) { policy.dataset!(text) }.reason.should eq("name")
      end
      expect_raises(ZpApi::Denied) { policy.dataset!("tank/vm") }.reason.should eq("prefix")
      expect_raises(ZpApi::Denied) { policy.dataset!("tank/vmx/a") }.reason.should eq("prefix")
      policy.snapshot_name!("a" * 200).size.should eq(200)
      ["a" * 201, ".", "..", "", "a/b", "a@b", "a b", "a\n", "-a"].each do |text|
        expect_raises(ZpApi::Invalid) { policy.snapshot_name!(text) }.reason.should eq("snapshot name")
      end
      ["tank/vm/a@", "@s", "tank/vm/a@s@t", "tank/vm/a", "tank/vm/a@s\n"].each do |text|
        expect_raises(ZpApi::Invalid) { policy.split_snapshot!(text) }
      end
    end
  end

  describe ZpSvc::Server do
    it "refuses an image that cannot be read before it creates anything" do
      server = ZpSvc::Server.new(zp_policy)
      closed = File.open("/dev/null")
      closed.close
      expect_raises(ZpApi::Invalid) { server.create_template_from("tank/vm/a", "1M", "golden", closed) }.reason.should eq("image")
      dir = File.open("/")
      begin
        expect_raises(ZpApi::Invalid) { server.create_template_from("tank/vm/a", "1M", "golden", dir) }.reason.should eq("image")
      ensure
        dir.close
      end
    end

    it "checks names and sizes before the image" do
      server = ZpSvc::Server.new(zp_policy)
      null = File.open("/dev/null")
      begin
        expect_raises(ZpApi::Invalid) { server.create_template_from("tank/vm/../a", "1M", "golden", null) }.reason.should eq("name")
        expect_raises(ZpApi::Invalid) { server.create_template_from("tank/vm/a", "1M", "gold en", null) }.reason.should eq("snapshot name")
        expect_raises(ZpApi::LimitExceeded) { server.create_template_from("tank/vm/a", "11G", "golden", null) }.limit.should eq("volume_size")
      ensure
        null.close
      end
    end
  end
end
