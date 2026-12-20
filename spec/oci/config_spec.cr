require "./spec_helper"

private alias O = FreeBSD::OCI

describe "FreeBSD::OCI::Config" do
  it "parses a podman/ocijail config" do
    config = O::Config.parse(OCI_PODMAN_CONFIG)
    config.oci_version.should eq("1.1.0")
    config.major_version.should eq(1)
    config.hostname.should eq("web")
    config.root.not_nil!.path.should eq("rootfs")
    config.root.not_nil!.readonly?.should be_false
    process = config.process.not_nil!
    process.args.should eq(["/bin/sh", "-c", "echo hello"])
    process.env.should contain("HOME=/root")
    process.cwd.should eq("/")
    process.no_new_privileges.should be_true
    process.user.uid.should eq(0)
    config.mounts.size.should eq(6)
    config.mounts[3].options.should eq(["rbind", "ro", "nosuid"])
    config.annotations["org.freebsd.jail.ip4.addr"].should eq("192.0.2.10,192.0.2.11")
    config.linux.not_nil!.resources.not_nil!.memory.not_nil!.limit.should eq(268435456)
    jail = config.freebsd.not_nil!.jail.not_nil!
    jail.host.should eq("new")
    jail.allow.should eq(["set_hostname"])
    jail.enforce_statfs.should eq(1)
    config.freebsd.not_nil!.devices[0].path.should eq("/dev/pf")
    config.freebsd.not_nil!.devfs.not_nil!.rules.should eq(["path 'bpf*' unhide"])
  end

  it "applies defaults for a minimal config" do
    config = O::Config.parse(oci_minimal)
    config.process.should be_nil
    config.mounts.should be_empty
    config.annotations.should be_empty
    config.hooks.should be_nil
  end

  it "accepts string or list for jail addresses" do
    list = O::Config.parse(oci_minimal(%(, "freebsd": {"jail": {"ip4Addr": ["10.0.0.1"], "ip6Addr": "::1,::2"}})))
    jail = list.freebsd.not_nil!.jail.not_nil!
    jail.ip4_addr.should eq(["10.0.0.1"])
    jail.ip6_addr.should eq("::1,::2")
  end

  it "keeps unknown keys" do
    config = O::Config.parse(oci_minimal(%(, "windows": {}, "process": {"args": ["x"], "oomScoreAdj": 3})))
    config.json_unmapped.keys.should eq(["windows"])
    config.process.not_nil!.json_unmapped.keys.should eq(["oomScoreAdj"])
  end

  it "rejects bad JSON and wrong types with ParseError" do
    expect_raises(O::ParseError, /invalid config.json/) { O::Config.parse("{") }
    expect_raises(O::ParseError) { O::Config.parse(%({"ociVersion": 1})) }
    expect_raises(O::ParseError) { O::Config.parse(%({"root": {"path": "r"}})) }
    expect_raises(O::ParseError) { O::Config.parse(oci_minimal(%(, "hostname": 5))) }
    expect_raises(O::ParseError) { O::Config.parse(oci_minimal(%(, "mounts": {}))) }
    expect_raises(O::ParseError) { O::Config.parse(oci_minimal(%(, "process": {"args": "sh"}))) }
  end

  it "rejects unsupported versions" do
    expect_raises(O::UnsupportedVersionError, /2.0.0/) { O::Config.parse(%({"ociVersion": "2.0.0"})) }
    expect_raises(O::UnsupportedVersionError) { O::Config.parse(%({"ociVersion": "banana"})) }
    O::Config.parse(%({"ociVersion": "1.2.1"})).major_version.should eq(1)
  end

  it "rejects configs that cannot describe a container" do
    expect_raises(O::InvalidConfigError, /args/) { O::Config.parse(oci_minimal(%(, "process": {"args": []}))) }
    expect_raises(O::InvalidConfigError, /cwd/) { O::Config.parse(oci_minimal(%(, "process": {"args": ["x"], "cwd": "tmp"}))) }
    expect_raises(O::InvalidConfigError, /destination/) do
      O::Config.parse(oci_minimal(%(, "mounts": [{"destination": "tmp", "type": "tmpfs"}])))
    end
  end

  it "reads a file and reports a missing one" do
    path = File.join(Dir.tempdir, "oci-config-#{Process.pid}.json")
    File.write(path, oci_minimal)
    begin
      O::Config.from_file(path).oci_version.should eq("1.0.2")
    ensure
      File.delete?(path)
    end
    expect_raises(O::ParseError, /cannot read/) { O::Config.from_file("/nonexistent/config.json") }
  end
end
