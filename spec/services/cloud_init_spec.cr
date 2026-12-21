require "../spec_helper"
require "../privsep/spec_helper"
require "../../src/freebsd/services/cloud_init"
require "file_utils"

private alias CiSvc = FreeBSD::Services::CloudInit
private alias CiModel = FreeBSD::CloudInit

private def ci_pair(server : CiSvc::Server) : CiSvc::Api::Client
  a, b = seqpacket_pair
  FreeBSD::Privsep::Edge.new(b, peer: "main", local: "cloud-init", dispatcher: server).start
  CiSvc::Api::Client.new(FreeBSD::Privsep::Edge.new(a, peer: "cloud-init", local: "main").start)
end

private def ci_open_server : CiSvc::Server
  CiSvc::Server.new(allow_seed: true, allow_rearm: true, allow_hostid: true)
end

private def ci_meta : CiModel::MetaData
  CiModel::MetaData.new("iid-1", local_hostname: "vm1", public_keys: ["ssh-ed25519 AAAA key"])
end

private def ci_user_data : CiModel::UserData
  data = CiModel::UserData.new
  data.hostname = "vm1"
  data.timezone = "Europe/Berlin"
  user = CiModel::User.new("admin", sudo: "ALL=(ALL) NOPASSWD:ALL", groups: ["wheel"])
  user.ssh_authorized_keys << "ssh-ed25519 AAAA admin"
  user.passwd = "$6$salt$" + "x" * 86
  data.users << user
  data.users << "default"
  data.groups << CiModel::Group.new("ops", ["admin"])
  data.packages << "tmux"
  data.runcmd << "service sshd restart"
  data.write_files << CiModel::WriteFile.new("/etc/motd", "hi\n", permissions: "0644", defer: true)
  data.chpasswd = CiModel::Chpasswd.new([CiModel::ChpasswdUser.new("root", "RANDOM")], true)
  data.ntp = CiModel::Ntp.new(["0.pool.ntp.org"], [] of String, true)
  data.power_state = CiModel::PowerState.new("reboot", "now", "bye", false)
  data.mounts << ["/dev/da1", "/data", "ufs", "rw", "0", "2"]
  data.ca_certs_trusted << "-----BEGIN CERTIFICATE-----"
  data
end

private def ci_network : CiModel::NetworkConfig
  network = CiModel::NetworkConfig.new
  network.ethernet("vtnet0", dhcp4: false, addresses: ["192.0.2.10/24"], gateway4: "192.0.2.1", mtu: 1400,
    match_macaddress: "52:54:00:00:00:01", set_name: "lan0")
  network.ethernets["vtnet0"].nameserver_addresses << "192.0.2.53"
  network
end

# The files of an ISO image, read back with libarchive.
private def ci_read_iso(image : Bytes) : Hash(String, {String, UInt32})
  files = {} of String => {String, UInt32}
  FreeBSD::Archive::Reader.open(IO::Memory.new(image)) do |archive|
    archive.each_entry do |entry|
      next unless entry.file?
      files[entry.path.lstrip("./")] = {archive.gets_to_end, entry.mode}
    end
  end
  files
end

private def ci_slurp(io : IO::FileDescriptor) : Bytes
  memory = IO::Memory.new
  IO.copy(io, memory)
  memory.to_slice
end

private def ci_tree(& : String, String ->)
  base = File.join(Dir.tempdir, "ci-svc-#{Random::Secure.hex(4)}")
  root = File.join(base, "clone")
  outside = File.join(base, "outside")
  Dir.mkdir_p(File.join(root, "etc/ssh"))
  Dir.mkdir_p(File.join(root, "home/alice/.ssh"))
  Dir.mkdir_p(File.join(root, "var/cache/nuageinit"))
  Dir.mkdir_p(File.join(root, "root/.ssh"))
  Dir.mkdir_p(outside)
  File.write(File.join(root, "etc/ssh/ssh_host_ed25519_key"), "k")
  File.write(File.join(root, "etc/ssh/ssh_host_ed25519_key.pub"), "p")
  File.write(File.join(root, "etc/ssh/sshd_config"), "c")
  File.write(File.join(root, "home/alice/.ssh/authorized_keys"), "old")
  File.write(File.join(root, "root/.ssh/authorized_keys"), "old")
  File.write(File.join(root, "var/cache/nuageinit/boot.sh"), "x")
  begin
    yield root, outside
  ensure
    FileUtils.rm_rf(base)
  end
end

private def ci_hostile_tree(root : String, outside : String) : Nil
  FileUtils.rm_rf(root)
  Dir.mkdir_p(root)
  Dir.mkdir_p(File.join(outside, "ssh"))
  Dir.mkdir_p(File.join(outside, "home/bob/.ssh"))
  Dir.mkdir_p(File.join(outside, "cache"))
  File.write(File.join(outside, "ssh/ssh_host_rsa_key"), "SECRET")
  File.write(File.join(outside, "home/bob/.ssh/authorized_keys"), "keep")
  File.write(File.join(outside, "cache/precious"), "keep")
  Dir.mkdir_p(File.join(root, "etc"))
  File.symlink(File.join(outside, "ssh"), File.join(root, "etc/ssh"))
  File.symlink(File.join(outside, "home"), File.join(root, "home"))
  Dir.mkdir_p(File.join(root, "var/cache"))
  File.symlink(File.join(outside, "cache"), File.join(root, "var/cache/nuageinit"))
  File.symlink(File.join(outside, "firstboot"), File.join(root, "firstboot"))
end

private def ci_outside_intact(outside : String) : Nil
  File.read(File.join(outside, "ssh/ssh_host_rsa_key")).should eq("SECRET")
  File.read(File.join(outside, "home/bob/.ssh/authorized_keys")).should eq("keep")
  File.read(File.join(outside, "cache/precious")).should eq("keep")
  File.exists?(File.join(outside, "firstboot")).should be_false
end

describe "FreeBSD::Services::CloudInit::Iso" do
  it "writes an image that libarchive reads back with Rock Ridge names" do
    files = {"meta-data" => "instance-id: x\n", "user-data" => "#cloud-config\nhostname: a\n",
             "network-config" => "version: 2\n", "vendor-data" => "#cloud-config\n"}
    mtime = Time.utc(2024, 5, 6, 7, 8, 9)
    image = CiSvc::Iso.build(files, mtime: mtime)
    (image.size % 2048).should eq(0)
    image[16 * 2048].should eq(1)
    String.new(image[16 * 2048 + 1, 5]).should eq("CD001")
    String.new(image[16 * 2048 + 40, 32]).strip.should eq("CIDATA")
    image[17 * 2048].should eq(255)
    read = ci_read_iso(image)
    read.keys.sort!.should eq(files.keys.sort!)
    files.each { |name, content| read[name][0].should eq(content) }
    read["user-data"][1].should eq(0o444)
  end

  it "holds a file larger than a sector and an empty one" do
    big = "x" * 5000
    read = ci_read_iso(CiSvc::Iso.build({"meta-data" => big, "user-data" => ""}))
    read["meta-data"][0].should eq(big)
    read["user-data"][0].should eq("")
  end

  it "refuses names that are not seed files and bad volume ids" do
    expect_raises(ArgumentError) { CiSvc::Iso.build({"../x" => "a"}) }
    expect_raises(ArgumentError) { CiSvc::Iso.build({"meta-data" => "a"}, volume_id: "bad id") }
  end

  it "is recognised by file(1)" do
    path = File.tempname("ci-svc-iso", ".iso")
    begin
      File.write(path, CiSvc::Iso.build({"meta-data" => "a: b\n"}))
      output = IO::Memory.new
      Process.run("/usr/bin/file", ["-b", path], output: output)
      output.to_s.should contain("ISO 9660 CD-ROM filesystem data")
      output.to_s.should contain("CIDATA")
    ensure
      File.delete(path) if File.exists?(path)
    end
  end

  it "has the same file names and contents as the libarchive seed" do
    seed = CiModel::Seed.new(ci_meta, ci_user_data, ci_network)
    mine = ci_read_iso(CiSvc::Iso.build(seed.files))
    theirs = ci_read_iso(seed.to_slice)
    mine.transform_values(&.[0]).should eq(theirs.transform_values(&.[0]))
    mine.transform_values(&.[1]).should eq(theirs.transform_values(&.[1]))
  end
end

describe "FreeBSD::Services::CloudInit::Records" do
  it "round-trips the documents through the wire form" do
    data = ci_user_data
    CiSvc::Records::UserData.from(data).to_model.to_yaml.should eq(data.to_yaml)
    meta = ci_meta
    CiSvc::Records::Meta.from(meta).to_model.to_yaml.should eq(meta.to_yaml)
    network = ci_network
    CiSvc::Records::Network.from(network).to_model.to_yaml.should eq(network.to_yaml)
  end

  it "keeps the free-form extra keys as YAML text" do
    meta = ci_meta
    meta.extra["custom"] = YAML.parse("{a: 1, b: [x, y]}")
    CiSvc::Records::Meta.from(meta).to_model.to_yaml.should eq(meta.to_yaml)
  end
end

describe "FreeBSD::Services::CloudInit::Server" do
  it_on_capsicum "builds a seed over the edge and answers with a read-only anonymous file" do
    with_trap_capture do |traps|
      client = ci_pair(ci_open_server)
      data = ci_user_data
      network = ci_network
      fd = client.build_seed(CiSvc::Records::Meta.from(ci_meta), CiSvc::Records::UserData.from(data),
        CiSvc::Records::Network.from(network))
      rights = FreeBSD::Capsicum::Capability::Rights.of(fd.fd)
      rights.includes?(:read).should be_true
      rights.includes?(:write).should be_false
      image = ci_slurp(fd)
      fd.close
      files = ci_read_iso(image)
      files["meta-data"][0].should eq(ci_meta.to_yaml)
      files["user-data"][0].should eq(data.to_yaml)
      files["network-config"][0].should eq(network.to_yaml)
      String.new(image[16 * 2048 + 40, 32]).strip.should eq("CIDATA")
      traps.none?.should be_true
    end
  end

  it_on_capsicum "allows nothing by default" do
    with_trap_capture do |traps|
      client = ci_pair(CiSvc::Server.new)
      meta = CiSvc::Records::Meta.from(ci_meta)
      data = CiSvc::Records::UserData.from(ci_user_data)
      ex = expect_raises(CiSvc::Api::Denied) { client.build_seed(meta, data, nil) }
      ex.what.should eq("build_seed")
      root = File.open("/")
      expect_raises(CiSvc::Api::Denied) { client.rearm(root, true, true, true, false) }
      root.close
      traps.none?.should be_true
    end
  end

  it_on_capsicum "refuses clear-text passwords and private keys however the client asks" do
    with_trap_capture do |_traps|
      client = ci_pair(CiSvc::Server.new(allow_seed: true))
      meta = CiSvc::Records::Meta.from(ci_meta)

      plain = CiModel::UserData.new
      user = CiModel::User.new("admin")
      user.plain_text_passwd = "hunter2"
      plain.users << user
      ex = expect_raises(CiSvc::Api::PlaintextPassword) { client.build_seed(meta, CiSvc::Records::UserData.from(plain), nil) }
      ex.reason.should_not contain("hunter2")

      verbatim = CiModel::UserData.new
      chpasswd = CiModel::Chpasswd.new([CiModel::ChpasswdUser.new("root", "hunter2")])
      verbatim.chpasswd = chpasswd
      expect_raises(CiSvc::Api::PlaintextPassword) { client.build_seed(meta, CiSvc::Records::UserData.from(verbatim), nil) }

      keys = CiModel::UserData.new
      keys.ssh_keys["ed25519_private"] = "-----BEGIN OPENSSH PRIVATE KEY-----"
      expect_raises(CiSvc::Api::PrivateKey) { client.build_seed(meta, CiSvc::Records::UserData.from(keys), nil) }

      # the switches belong to the server: a client cannot set them
      allowed = ci_pair(CiSvc::Server.new(allow_seed: true, allow_plaintext_passwords: true, allow_private_keys: true))
      fd = allowed.build_seed(meta, CiSvc::Records::UserData.from(plain), nil)
      fd.close
      fd = allowed.build_seed(meta, CiSvc::Records::UserData.from(keys), nil)
      fd.close
    end
  end

  it_on_capsicum "refuses free-form extra keys unless allowed, and invalid content" do
    with_trap_capture do |_traps|
      strict = ci_pair(CiSvc::Server.new(allow_seed: true))
      meta = ci_meta
      meta.extra["custom"] = YAML::Any.new("x")
      data = CiSvc::Records::UserData.from(ci_user_data)
      expect_raises(CiSvc::Api::Denied) { strict.build_seed(CiSvc::Records::Meta.from(meta), data, nil) }
      loose = ci_pair(CiSvc::Server.new(allow_seed: true, allow_extra: true))
      loose.build_seed(CiSvc::Records::Meta.from(meta), data, nil).close

      broken = CiSvc::Records::Meta.new("iid", nil, nil, nil, [] of String, {"k" => "[unterminated"})
      expect_raises(CiSvc::Api::Invalid) { loose.build_seed(broken, data, nil) }
    end
  end

  it_on_capsicum "limits the image size" do
    with_trap_capture do |_traps|
      client = ci_pair(CiSvc::Server.new(allow_seed: true, max_image: 20_000_u64))
      data = CiModel::UserData.new
      data.runcmd << "x" * 10_000
      ex = expect_raises(CiSvc::Api::TooLarge) do
        client.build_seed(CiSvc::Records::Meta.from(ci_meta), CiSvc::Records::UserData.from(data), nil)
      end
      ex.limit.should eq(20_000_u64)
    end
  end

  it_on_capsicum "rearms a clone through its directory descriptor" do
    with_trap_capture do |traps|
      ci_tree do |root, _outside|
        client = ci_pair(ci_open_server)
        fd = File.open(root)
        result = client.rearm(fd, true, true, true, false)
        fd.close
        result.firstboot.should be_true
        result.host_keys.sort!.should eq(["/etc/ssh/ssh_host_ed25519_key", "/etc/ssh/ssh_host_ed25519_key.pub"])
        result.authorized_keys.sort!.should eq(["/home/alice/.ssh/authorized_keys", "/root/.ssh/authorized_keys"])
        result.cache.should eq(["/var/cache/nuageinit/boot.sh"])
        File.exists?(File.join(root, "firstboot")).should be_true
        File.exists?(File.join(root, "etc/ssh/sshd_config")).should be_true
        File.exists?(File.join(root, "etc/ssh/ssh_host_ed25519_key")).should be_false
        traps.none?.should be_true
      end
    end
  end

  it_on_capsicum "does not follow a hostile symlink tree out of the clone" do
    with_trap_capture do |_traps|
      ci_tree do |root, outside|
        ci_hostile_tree(root, outside)
        client = ci_pair(ci_open_server)
        fd = File.open(root)
        expect_raises(CiSvc::Api::Failed) { client.rearm(fd, true, true, true, true) }
        fd.close
        ci_outside_intact(outside)
        File.symlink?(File.join(root, "firstboot")).should be_true
      end
    end
  end

  it_on_capsicum "refuses hostid unless allowed and a descriptor that is not a directory" do
    with_trap_capture do |_traps|
      ci_tree do |root, _outside|
        client = ci_pair(CiSvc::Server.new(allow_rearm: true))
        fd = File.open(root)
        ex = expect_raises(CiSvc::Api::Denied) { client.rearm(fd, true, true, true, true) }
        ex.what.should eq("hostid")
        fd.close
        file = File.open(File.join(root, "etc/ssh/sshd_config"))
        expect_raises(CiSvc::Api::Invalid) { client.rearm(file, true, true, true, false) }
        file.close
      end
    end
  end

  it_on_capsicum "limits the rights of the root descriptor to what a rearm needs" do
    ci_tree do |root, _outside|
      fd = FreeBSD::SafeFS.open_dir(root)
      begin
        FreeBSD::Capsicum::Capability::Rights.new.add_raw(CiSvc::REARM_RIGHTS).apply_to(fd)
        rights = FreeBSD::Capsicum::Capability::Rights.of(fd)
        rights.includes?(:unlinkat).should be_true
        rights.includes?(:fchmod).should be_true
        rights.includes?(:fexecve).should be_false
        rights.includes?(:ftruncate).should be_false
        rights.includes?(:futimes).should be_false
        rights.includes?(:symlinkat).should be_false
        expect_raises(FreeBSD::SafeFS::Error) { FreeBSD::SafeFS.mkdir_p_at(fd, "new") }
        Dir.exists?(File.join(root, "new")).should be_false
        FreeBSD::CloudInit.rearm_at(fd).firstboot.should be_true
      ensure
        LibC.close(fd)
      end
    end
  end

  it_on_capsicum "works in capability mode and cannot open paths there" do
    ci_tree do |root, outside|
      ci_hostile_root = File.join(File.dirname(root), "hostile")
      ci_hostile_tree(ci_hostile_root, outside)
      outside_file = File.join(outside, "ssh/ssh_host_rsa_key")
      good = File.open(root)
      bad = File.open(ci_hostile_root)
      in_sandbox_child do
        a, b = seqpacket_pair
        FreeBSD::Capsicum.sandbox!
        FreeBSD::Privsep.on_trap { |event| raise "trap: #{event.inspect}" }
        FreeBSD::Privsep::Edge.new(b, peer: "main", local: "cloud-init", dispatcher: ci_open_server).start
        client = CiSvc::Api::Client.new(FreeBSD::Privsep::Edge.new(a, peer: "cloud-init", local: "main").start)

        # a path cannot be opened any more, whoever asks
        ex = expect_raises(File::Error) { File.open(outside_file) }
        raise "unexpected: #{ex.message}" unless ex.message.to_s =~ /capability mode/i
        expect_raises(Exception) { FreeBSD::CloudInit.rearm(root) }

        fd = client.build_seed(CiSvc::Records::Meta.from(ci_meta), CiSvc::Records::UserData.from(ci_user_data), nil)
        files = ci_read_iso(ci_slurp(fd))
        fd.close
        raise "meta-data wrong" unless files["meta-data"][0] == ci_meta.to_yaml

        result = client.rearm(good, true, true, true, true)
        raise "not rearmed" unless result.firstboot && result.host_keys.size == 2

        expect_raises(CiSvc::Api::Failed) { client.rearm(bad, true, true, true, false) }
      end
      good.close
      bad.close
      File.exists?(File.join(root, "firstboot")).should be_true
      File.exists?(File.join(root, "etc/ssh/ssh_host_ed25519_key")).should be_false
      File.read(outside_file).should eq("SECRET")
      File.read(File.join(outside, "home/bob/.ssh/authorized_keys")).should eq("keep")
      File.read(File.join(outside, "cache/precious")).should eq("keep")
      File.exists?(File.join(outside, "firstboot")).should be_false
    end
  end
end
