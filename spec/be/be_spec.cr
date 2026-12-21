require "./spec_helper"

private alias B = FreeBSD::BE

describe FreeBSD::BE do
  it "validates boot environment names" do
    B.valid_name?("default").should be_true
    B.valid_name?("14.2-RELEASE_p3").should be_true
    B.valid_name?("pre-upgrade").should be_true
    B.valid_name?("").should be_false
    B.valid_name?("a/b").should be_false
    B.valid_name?("a@snap").should be_false
    B.valid_name?("with space").should be_false
    B.valid_name?("a:b").should be_false
    B.valid_name?(".").should be_false
    B.valid_name?("..").should be_false
    B.valid_name?("x" * 256).should be_false
  end

  it "formats sizes like zfs(8)" do
    B.format_size(0_u64).should eq("0B")
    B.format_size(1023_u64).should eq("1023B")
    B.format_size(1024_u64).should eq("1K")
    B.format_size(1536_u64 * 1024 * 1024).should eq("1.5G")
    B.format_size(340_u64 * 1024 * 1024).should eq("340M")
    B.format_size(12_u64 * 1024 * 1024 * 1024 + 512_u64 * 1024 * 1024).should eq("12.5G")
  end

  describe B::Entry do
    it "reads libbe's property list" do
      props = {
        "name"       => "default",
        "dataset"    => "zroot/ROOT/default",
        "active"     => true,
        "nextboot"   => false,
        "mounted"    => "-",
        "mountpoint" => "/",
        "origin"     => "zroot/ROOT/old@2024-01-01-10:00:00-0",
        "creation"   => "1700000000",
        "used"       => "1073741824",
        "usedds"     => "1000",
        "usedsnap"   => "none",
        "referenced" => "2147483648",
      } of String => B::PropValue
      entry = B::Entry.from_props(props)
      entry.name.should eq("default")
      entry.dataset.should eq("zroot/ROOT/default")
      entry.active.should be_true
      entry.nextboot.should be_false
      entry.flags.should eq("N")
      entry.mounted.should be_nil
      entry.mountpoint.should eq("/")
      entry.origin.should eq("zroot/ROOT/old@2024-01-01-10:00:00-0")
      entry.created.should eq(Time.unix(1_700_000_000))
      entry.used.should eq(1073741824_u64)
      entry.used_by_dataset.should eq(1000_u64)
      entry.used_by_snapshots.should be_nil
      entry.referenced.should eq(2147483648_u64)
      entry.to_s.should eq("default N / 1G 2023-11-14 22:13")
    end

    it "copes with missing properties and shows both flags" do
      props = {"name" => "x", "dataset" => "p/ROOT/x", "active" => true, "nextboot" => true} of String => B::PropValue
      entry = B::Entry.from_props(props)
      entry.flags.should eq("NR")
      entry.created.should be_nil
      entry.used.should be_nil
      entry.to_s.should eq("x NR - -")
      B::Entry.from_props({"name" => "y", "dataset" => "p/ROOT/y"} of String => B::PropValue).flags.should eq("-")
    end

    it "reads snapshot properties" do
      snap = B::Snapshot.from_props({"name" => "default@a", "dataset" => "p/ROOT/default@a", "creation" => "5", "used" => "7"} of String => B::PropValue)
      snap.name.should eq("default@a")
      snap.created.should eq(Time.unix(5))
      snap.used.should eq(7_u64)
      snap.referenced.should be_nil
    end
  end

  describe B::Error do
    it "maps libbe codes to classes" do
      {
        1 => B::InvalidNameError, 2 => B::ExistsError, 3 => B::NotFoundError, 4 => B::PermissionError,
        5 => B::ActiveError, 6 => B::MountedError, 7 => B::PathError, 8 => B::PathError, 9 => B::PathError,
        10 => B::PathError, 11 => B::OriginError, 12 => B::MountedError, 13 => B::NotMountedError,
        14 => B::ZfsError, 15 => B::ZfsError, 16 => B::ZfsError, 17 => B::NoPoolError, 18 => B::ZfsError,
        19 => B::ZfsError, 20 => B::OriginError, 21 => B::OriginError,
      }.each do |code, klass|
        error = B::Error.from_code("be_x", "name", code, "detail")
        error.class.should eq(klass)
        error.code.should eq(code)
        error.message.should eq("be_x name: detail")
      end
      B::Error.from_code("be_x", "n", 99, "d").class.should eq(B::Error)
    end
  end

  it "refuses names and snapshot references that leave the BE root" do
    expect_raises(B::InvalidNameError) { B.check_name!("../other") }
    expect_raises(B::InvalidNameError) { B.check_name!("a/b") }
    expect_raises(B::InvalidNameError) { B.check_name!("a\0b") }
    B.check_name!("default").should eq("default")

    B.check_snapshot_ref!("zroot/ROOT", "default@daily").should eq("default@daily")
    B.check_snapshot_ref!("zroot/ROOT", "zroot/ROOT/default@daily")
    ["other/pool/ds@x", "zroot/ROOT/../other@x", "zroot/ROOT/a/b@x", "zroot/ROOT/default", "zroot/ROOT/x@a@b",
     "zroot/ROOT2/x@a", "zroot/ROOT/x@a/b", "a/b@c", "default@da ily", "def\0ault@x"].each do |bad|
      expect_raises(B::InvalidNameError, message: /./) { B.check_snapshot_ref!("zroot/ROOT", bad) }
    end
    expect_raises(B::InvalidNameError) { B.check_snapshot_name!("a/b") }
    expect_raises(ArgumentError) { B.check_no_nul!("a\0b") }
  end

  it "has a platform flag" do
    B::SUPPORTED.should eq({{ flag?(:freebsd) }})
  end
end
