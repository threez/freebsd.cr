require "./spec_helper"

# Works without /dev/zfs access: libzfs's static property tables, name
# validation, size parsing and the DSLs.
describe "FreeBSD::ZFS catalogue" do
  it_on_capsicum "describes native dataset properties" do
    info = FreeBSD::ZFS.describe("compression") || fail "no compression"
    info.name.should eq("compression")
    info.type.index?.should be_true
    info.values.to_s.should contain("lz4")
    info.inheritable?.should be_true
    info.readonly?.should be_false
    info.kinds.filesystem?.should be_true
    info.kinds.volume?.should be_true

    used = FreeBSD::ZFS.describe("used") || fail "no used"
    used.readonly?.should be_true
    used.type.number?.should be_true

    FreeBSD::ZFS.describe("casesensitivity").try(&.create_only?).should be_true
    FreeBSD::ZFS.describe("mountpoint").try(&.type.string?).should be_true
    FreeBSD::ZFS.describe("volsize").try(&.kinds.filesystem?).should be_false
    FreeBSD::ZFS.describe("no_such_prop").should be_nil
    FreeBSD::ZFS.describe("com.example:role").should be_nil
  end

  it_on_capsicum "lists the properties per dataset kind" do
    fs = FreeBSD::ZFS.catalogue(:filesystem).map(&.name)
    fs.should contain("mountpoint")
    fs.should contain("compression")
    fs.should_not contain("volsize")

    vol = FreeBSD::ZFS.catalogue(:volume).map(&.name)
    vol.should contain("volsize")
    vol.should_not contain("mountpoint")

    snap = FreeBSD::ZFS.catalogue(:snapshot).map(&.name)
    snap.should contain("referenced")
    snap.should_not contain("quota")
  end

  it_on_capsicum "lists and describes pool properties" do
    names = FreeBSD::ZFS::Pool.catalogue.map(&.name)
    names.should contain("health")
    names.should contain("ashift")
    FreeBSD::ZFS::Pool.describe("health").try(&.readonly?).should be_true
    FreeBSD::ZFS::Pool.describe("autoexpand").try(&.readonly?).should be_false
    FreeBSD::ZFS::Pool.describe("nope").should be_nil
  end

  it_on_capsicum "validates names like libzfs" do
    FreeBSD::ZFS.valid_name?("tank").should be_true
    FreeBSD::ZFS.valid_name?("tank/www/data-1.2_x:y").should be_true
    FreeBSD::ZFS.valid_name?("tank//www").should be_false
    FreeBSD::ZFS.valid_name?("tank/www/").should be_false
    FreeBSD::ZFS.valid_name?("tank/w$w").should be_false
    FreeBSD::ZFS.valid_name?("tank/www@daily").should be_false
    FreeBSD::ZFS.valid_name?("tank/www@daily", :snapshot).should be_true
    FreeBSD::ZFS.valid_name?("tank/www", :snapshot).should be_false
    FreeBSD::ZFS.valid_name?("tank\0x").should be_false
  end

  it_on_capsicum "recognizes user property names" do
    FreeBSD::ZFS.user_property?("com.example:role").should be_true
    FreeBSD::ZFS.user_property?("compression").should be_false
  end

  it_on_capsicum "parses and formats sizes like zfs(8)" do
    FreeBSD::ZFS.parse_size("512").should eq(512)
    FreeBSD::ZFS.parse_size("4k").should eq(4096)
    FreeBSD::ZFS.parse_size("10G").should eq(10_737_418_240)
    FreeBSD::ZFS.parse_size("1.5T").should eq(1_649_267_441_664)
    FreeBSD::ZFS.parse_size("none").should eq(0)
    expect_raises(FreeBSD::ZFS::InvalidError) { FreeBSD::ZFS.parse_size("ten gigs") }
    FreeBSD::ZFS.format_size(1_610_612_736).should eq("1.50G")
    FreeBSD::ZFS.format_size(512).should eq("512")
  end
end

describe FreeBSD::ZFS::Properties do
  it "records directives in zfs(8) syntax" do
    props = FreeBSD::ZFS.properties do
      mountpoint "/www"
      canmount :noauto
      compression :zstd
      checksum :sha256
      recordsize "1M"
      copies 2
      dedup false
      sync :disabled
      quota "10G"
      refquota :none
      reservation 1024
      atime false
      readonly
      exec false
      xattr :sa
      snapdir :visible
      jailed
      casesensitivity :insensitive
      utf8only
      user "com.example:role", "web"
      prop "dnodesize", "auto"
      prop "logbias", :throughput
    end
    props.to_h.should eq({
      "mountpoint"       => "/www",
      "canmount"         => "noauto",
      "compression"      => "zstd",
      "checksum"         => "sha256",
      "recordsize"       => "1M",
      "copies"           => "2",
      "dedup"            => "off",
      "sync"             => "disabled",
      "quota"            => "10G",
      "refquota"         => "none",
      "reservation"      => "1024",
      "atime"            => "off",
      "readonly"         => "on",
      "exec"             => "off",
      "xattr"            => "sa",
      "snapdir"          => "visible",
      "jailed"           => "on",
      "casesensitivity"  => "insensitive",
      "utf8only"         => "on",
      "com.example:role" => "web",
      "dnodesize"        => "auto",
      "logbias"          => "throughput",
    })
  end

  it "lets a later directive replace an earlier one" do
    props = FreeBSD::ZFS.properties do
      compression :lz4
      atime true
      compression false
    end
    props.to_a.should eq([{"atime", "on"}, {"compression", "off"}])
    props["compression"].should eq("off")
    props.has_key?("quota").should be_false
  end

  it "keeps the caller's locals reachable" do
    root = "/srv/x"
    FreeBSD::ZFS.properties { mountpoint root }["mountpoint"].should eq("/srv/x")
  end

  it "rejects user properties without a namespace" do
    expect_raises(FreeBSD::ZFS::InvalidError, /:/) do
      FreeBSD::ZFS.properties { user "role", "web" }
    end
  end

  it "converts values" do
    FreeBSD::ZFS.value_string(true).should eq("on")
    FreeBSD::ZFS.value_string(false).should eq("off")
    FreeBSD::ZFS.value_string(:lz4).should eq("lz4")
    FreeBSD::ZFS.value_string(42_u64).should eq("42")
    FreeBSD::ZFS.normalize({compression: :lz4, atime: false}).should eq([{"compression", "lz4"}, {"atime", "off"}])
  end
end

describe FreeBSD::ZFS::PoolSpec do
  it "records the vdev layout and properties" do
    dir = File.tempname("zfsspec")
    Dir.mkdir_p(dir)
    files = (1..4).map { |i| File.join(dir, "d#{i}.img").tap { |path| File.write(path, "") } }
    begin
      spec = FreeBSD::ZFS::PoolSpec.new
      spec.mirror files[0], files[1]
      spec.raidz files[0], files[1], files[2], parity: 2
      spec.vdev "ada7"
      spec.log "/dev/nvd0", "/dev/nvd1", mirror: true
      spec.cache "nvd2"
      spec.spare files[3]
      spec.ashift 12
      spec.autoexpand
      spec.altroot "/mnt"
      spec.mountpoint "/tank"
      spec.filesystem { compression :lz4 }

      spec.vdevs.map(&.type).should eq(["mirror", "raidz", "disk"])
      spec.vdevs[0].children.map(&.type).should eq(["file", "file"])
      spec.vdevs[0].children.map(&.path).should eq([files[0], files[1]])
      spec.vdevs[1].parity.should eq(2)
      spec.vdevs[2].path.should eq("/dev/ada7")
      spec.logs.size.should eq(1)
      spec.logs[0].type.should eq("mirror")
      spec.logs[0].bias.should eq("log")
      spec.caches.map(&.path).should eq(["/dev/nvd2"])
      spec.spares.map(&.type).should eq(["file"])
      spec.properties.should eq([{"ashift", "12"}, {"autoexpand", "on"}, {"altroot", "/mnt"}, {"cachefile", "none"}])
      spec.filesystem_properties.to_h.should eq({"mountpoint" => "/tank", "compression" => "lz4"})
    ensure
      FileUtils.rm_rf(dir)
    end
  end

  it "rejects impossible layouts" do
    spec = FreeBSD::ZFS::PoolSpec.new
    expect_raises(FreeBSD::ZFS::InvalidError, /two devices/) { spec.mirror "ada1" }
    expect_raises(FreeBSD::ZFS::InvalidError, /parity/) { spec.raidz "ada1", "ada2", "ada3", parity: 4 }
    expect_raises(FreeBSD::ZFS::InvalidError, /at least 3/) { spec.raidz "ada1", "ada2", parity: 2 }
  end
end

describe "FreeBSD::ZFS without kernel access" do
  it_on_capsicum "raises instead of terminating the process" do
    next if FreeBSD::ZFS.available?
    # libzfs_core would errx(3) on its first ioctl; the bindings refuse
    # earlier with a normal exception.
    expect_raises(FreeBSD::ZFS::Error) { FreeBSD::ZFS.open("zroot") }
    expect_raises(FreeBSD::ZFS::Error) { FreeBSD::ZFS::Pool.all }
  end
end

describe "FreeBSD::ZFS::Pool.features" do
  it_on_capsicum "lists the feature flags libzfs knows" do
    features = FreeBSD::ZFS::Pool.features
    names = features.map(&.name)
    names.should contain("async_destroy")
    names.should contain("lz4_compress")
    names.uniq.size.should eq(names.size)
    lz4 = features.find! { |feature| feature.name == "lz4_compress" }
    lz4.guid.should eq("org.illumos:lz4_compress")
    lz4.description.should_not be_empty
  end
end
