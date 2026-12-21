require "../../spec_helper"
require "../../../src/freebsd/services/zfs"

private alias ZPolicy = FreeBSD::Services::Zfs::Policy
private alias ZApi = FreeBSD::Services::Zfs::Api

private def zpolicy
  ZPolicy.new(prefix: "tank/vm", max_volume_size: "100G", max_datasets: 5, operations: ZPolicy::ALL_OPERATIONS)
end

describe FreeBSD::Services::Zfs::Policy do
  describe ".dataset_name?" do
    it "accepts plain dataset paths" do
      ZPolicy.dataset_name?("tank").should be_true
      ZPolicy.dataset_name?("tank/vm/web-1.example_2:x").should be_true
    end

    it "rejects snapshots, bookmarks, dots, empties and odd characters" do
      ["", "tank/", "/tank", "tank//vm", "tank/../etc", "tank/./vm", "tank/vm@snap", "tank/vm#bm",
       "tank/vm snap", "tank/vm%", "tank/-vm", "tank/vm\0x", "tank/vm\n", "tank/v;m", "tank/vm\\x",
       "tank/" + "a" * 250].each do |name|
        ZPolicy.dataset_name?(name).should be_false
      end
    end
  end

  describe ".parse_size" do
    it "parses zfs(8) sizes" do
      ZPolicy.parse_size("4096").should eq(4096_u64)
      ZPolicy.parse_size("1k").should eq(1024_u64)
      ZPolicy.parse_size("20G").should eq(20_u64 << 30)
      ZPolicy.parse_size("1.5T").should eq((3_u64 << 40) // 2)
      ZPolicy.parse_size("512MiB").should eq(512_u64 << 20)
      ZPolicy.parse_size("2gb").should eq(2_u64 << 30)
    end

    it "rejects zero, negatives, garbage and overflow" do
      ["", "0", "0G", "-1G", "none", "G", "1x", "1 G", "1.5", "0x10", "1e3", "99999999999999999999E", "20G\n", "１G"].each do |text|
        expect_raises(ZApi::Invalid) { ZPolicy.parse_size(text) }
      end
    end
  end

  describe "a default policy" do
    it "denies everything" do
      policy = ZPolicy.new
      ZPolicy::Op.each do |op|
        expect_raises(ZApi::Denied) { policy.allow!(op) }
      end
      policy.below?("tank/vm/a").should be_false
      expect_raises(ZApi::Denied) { policy.dataset!("tank/vm/a") }
      expect_raises(ZApi::LimitExceeded) { policy.size!("1G") }
      expect_raises(ZApi::LimitExceeded) { policy.room!(0) }
    end

    it "needs the operation as well as the prefix" do
      policy = ZPolicy.new(prefix: "tank/vm", operations: [ZPolicy::Op::List])
      policy.allow!(ZPolicy::Op::List)
      ex = expect_raises(ZApi::Denied) { policy.allow!(ZPolicy::Op::Destroy) }
      ex.reason.should eq("operation")
    end
  end

  describe "#dataset!" do
    it "accepts names strictly below the prefix" do
      zpolicy.dataset!("tank/vm/web1").should eq("tank/vm/web1")
      zpolicy.dataset!("tank/vm/a/b").should eq("tank/vm/a/b")
    end

    it "refuses the prefix itself, siblings, parents and other pools" do
      ["tank/vm", "tank", "tank/vmx", "tank/vmx/a", "tank/other/a", "tank/va", "other/vm/a"].each do |name|
        expect_raises(ZApi::Denied) { zpolicy.dataset!(name) }
      end
      expect_raises(ZApi::Invalid) { zpolicy.dataset!("tank/vm/") }
    end

    it "refuses .. escapes, snapshots, bookmarks and NUL tricks" do
      ["tank/vm/../etc", "tank/vm/..", "tank/vm/a/../../b", "tank/vm/a@s", "tank/vm/a#b", "tank/vm\0/a", "tank/vm/a\0",
       "tank/vm/./a", "tank/vm//a", "tank/vm/%a"].each do |name|
        expect_raises(ZApi::Invalid) { zpolicy.dataset!(name) }
      end
    end

    it "reports the reason" do
      expect_raises(ZApi::Denied) { zpolicy.dataset!("tank/other") }.reason.should eq("prefix")
      expect_raises(ZApi::Invalid) { zpolicy.dataset!("tank/vm/../x") }.reason.should eq("name")
    end
  end

  describe "#split_snapshot! and #snapshot_name!" do
    it "splits volume@name" do
      zpolicy.split_snapshot!("tank/vm/a@golden").should eq({"tank/vm/a", "golden"})
    end

    it "refuses malformed snapshot names" do
      ["tank/vm/a", "tank/vm/a@", "tank/vm/a@@x", "tank/vm/a@x@y", "tank/vm/a@x/y", "tank/vm/a@..", "tank/vm/a@x#y", "@x"].each do |name|
        expect_raises(ZApi::Invalid) { zpolicy.split_snapshot!(name) }
      end
      expect_raises(ZApi::Denied) { zpolicy.split_snapshot!("tank/other/a@x") }
    end
  end

  describe "#listing_root!" do
    it "defaults to the prefix and accepts the prefix and below" do
      zpolicy.listing_root!("").should eq("tank/vm")
      zpolicy.listing_root!("tank/vm").should eq("tank/vm")
      zpolicy.listing_root!("tank/vm/a").should eq("tank/vm/a")
    end

    it "refuses everything else" do
      expect_raises(ZApi::Denied) { zpolicy.listing_root!("tank") }
      expect_raises(ZApi::Denied) { zpolicy.listing_root!("tank/vmx") }
      expect_raises(ZApi::Invalid) { zpolicy.listing_root!("tank/vm/../..") }
    end
  end

  describe "limits" do
    it "caps the volume size" do
      zpolicy.size!("100G").should eq(100_u64 << 30)
      expect_raises(ZApi::LimitExceeded) { zpolicy.size!("101G") }
      expect_raises(ZApi::Invalid) { zpolicy.size!("-1") }
    end

    it "caps the number of datasets" do
      zpolicy.room!(4)
      expect_raises(ZApi::LimitExceeded) { zpolicy.room!(5) }
    end
  end

  describe "configuration" do
    it "rejects a bad prefix or size" do
      expect_raises(ArgumentError) { ZPolicy.new(prefix: "tank/../x") }
      expect_raises(ArgumentError) { ZPolicy.new(prefix: "") }
      expect_raises(ArgumentError) { ZPolicy.new(prefix: "tank/vm@s") }
      expect_raises(ArgumentError) { ZPolicy.new(prefix: "tank", max_volume_size: "lots") }
      expect_raises(ArgumentError) { ZPolicy.new(prefix: "tank", max_datasets: -1) }
    end
  end
end
