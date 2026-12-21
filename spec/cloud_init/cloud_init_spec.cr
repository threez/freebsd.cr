require "./spec_helper"

private alias CI = FreeBSD::CloudInit

# Collects Log.warn messages while the block runs.
private def capture_warnings(&) : Array(String)
  backend = Log::MemoryBackend.new
  Log.with_context do
    CI::Log.backend = backend
    CI::Log.level = Log::Severity::Warn
    yield
  end
  backend.entries.map(&.message)
ensure
  CI::Log.backend = Log::IOBackend.new
end

describe FreeBSD::Crypt do
  it "recognises its own hashes, whatever the salt, and rounds= hashes" do
    500.times { FreeBSD::Crypt.hash?("$6$#{FreeBSD::Crypt.random_salt}$abc").should be_true }
    FreeBSD::Crypt.hash?("$6$rounds=5000$ab./cd$abc").should be_true
    FreeBSD::Crypt.hash?("plain text").should be_false
  end

  {% if flag?(:freebsd) %}
    it "matches openssl passwd -6 for a given salt" do
      output = IO::Memory.new
      Process.run("/usr/bin/openssl", ["passwd", "-6", "-salt", "abcdefgh", "s3cret pass"], output: output)
      FreeBSD::Crypt.sha512("s3cret pass", "abcdefgh").should eq(output.to_s.strip)
    end

    it "uses known SHA-512 crypt vectors" do
      # From the SHA-crypt specification (Drepper).
      FreeBSD::Crypt.sha512("Hello world!", "saltstring").should eq(
        "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1")
    end

    it "supports rounds and random salts" do
      FreeBSD::Crypt.sha512("Hello world!", "saltstringsaltst", rounds: 10_000).should eq(
        "$6$rounds=10000$saltstringsaltst$OW1/O6BYHV6BcXZu8QVeXbDWra3Oeqh0sbHbbMCVNSnCM/UrjmM0Dp8vOuZeHBy/YTBmSK6H9qs/y3RnOaw5v.")
      first = FreeBSD::Crypt.sha512("pw")
      second = FreeBSD::Crypt.sha512("pw")
      first.should match(/\A\$6\$[.\/0-9A-Za-z]{16}\$[.\/0-9A-Za-z]{86}\z/)
      first.should_not eq(second)
    end

    it "rejects bad salts and rounds" do
      expect_raises(FreeBSD::Crypt::Error) { FreeBSD::Crypt.sha512("x", "bad salt!") }
      expect_raises(FreeBSD::Crypt::Error) { FreeBSD::Crypt.sha512("x", "ok", rounds: 5) }
    end
  {% end %}

  it "recognises hashes" do
    FreeBSD::Crypt.hash?("$6$salt$abc").should be_true
    FreeBSD::Crypt.hash?("$y$j9T$salt$abc").should be_false # yescrypt letters: nuageinit's own pattern is digits only
    FreeBSD::Crypt.hash?("plain").should be_false
  end
end

describe FreeBSD::CloudInit::UserData do
  it "serialises as #cloud-config with the nuageinit keys" do
    data = CI::UserData.new
    data.hostname = "vm0"
    data.timezone = "Europe/Berlin"
    data.manage_etc_hosts = true
    data.packages << "tmux" << "git"
    data.package_update = true
    data.runcmd << "service sshd restart" << "echo 'done: yes'"
    data.bootcmd << "echo boot"
    data.ssh_pwauth = false
    data.write_files << CI::WriteFile.new("/etc/motd", "hello\nworld\n", permissions: "0644", owner: "root:wheel")
    user = CI::User.new("admin", groups: ["wheel"], sudo: "ALL=(ALL) NOPASSWD:ALL", shell: "/bin/sh")
    user.ssh_authorized_keys << "ssh-ed25519 AAAA test"
    data.users << "default"
    data.users << user

    text = data.to_yaml
    text.should start_with("#cloud-config\n")
    text.should_not contain("---")
    parsed = YAML.parse(text)
    parsed["hostname"].as_s.should eq("vm0")
    parsed["manage_etc_hosts"].as_bool.should be_true
    parsed["ssh_pwauth"].as_bool.should be_false
    parsed["packages"].as_a.map(&.as_s).should eq(["tmux", "git"])
    parsed["runcmd"].as_a.map(&.as_s).should eq(["service sshd restart", "echo 'done: yes'"])
    parsed["write_files"][0]["content"].as_s.should eq("hello\nworld\n")
    parsed["write_files"][0]["permissions"].as_s.should eq("0644")
    parsed["users"][0].as_s.should eq("default")
    parsed["users"][1]["name"].as_s.should eq("admin")
    parsed["users"][1]["groups"].as_a.map(&.as_s).should eq(["wheel"])
    parsed["users"][1]["sudo"].as_s.should eq("ALL=(ALL) NOPASSWD:ALL")
    parsed["users"][1]["ssh_authorized_keys"][0].as_s.should eq("ssh-ed25519 AAAA test")
    parsed.as_h.has_key?("timezone").should be_true
    parsed.as_h.has_key?("locale").should be_false
    parsed.as_h.keys.map(&.as_s).each { |key| CI::UserData::SUPPORTED_KEYS.should contain(key) }
  end

  it "quotes strings that YAML would turn into other types" do
    data = CI::UserData.new
    data.runcmd << "true" << "123" << "null" << "yes"
    data.users << CI::User.new("1234")
    parsed = YAML.parse(data.to_yaml)
    parsed["runcmd"].as_a.map(&.as_s).should eq(["true", "123", "null", "yes"])
    parsed["users"][0]["name"].as_s.should eq("1234")
  end

  it "keeps hashed passwords and picks type text for plain chpasswd passwords" do
    data = CI::UserData.new
    data.allow_plaintext_passwords = true
    hash = "$6$salt$abcdefghijklmnopqrstuv"
    data.chpasswd = CI::Chpasswd.new([
      CI::ChpasswdUser.new("root", "hunter2"),
      CI::ChpasswdUser.new("admin", hash),
    ], expire: false)
    parsed = YAML.parse(data.to_yaml)
    users = parsed["chpasswd"]["users"].as_a
    users[0]["type"].as_s.should eq("text")
    users[0]["password"].as_s.should eq("hunter2")
    users[1].as_h.has_key?("type").should be_false
    users[1]["password"].as_s.should eq(hash)
    parsed["chpasswd"]["expire"].as_bool.should be_false
    data.warnings.size.should eq(1)
    data.warnings.first.should contain("clear text")
  end

  it "hashes passwords with sha512" do
    {% if flag?(:freebsd) %}
      user = CI::User.new("admin")
      user.password = "secret"
      user.passwd.not_nil!.should start_with("$6$")
      CI::ChpasswdUser.hashed("root", "secret").password.should start_with("$6$")
    {% end %}
  end

  it "warns about keys nuageinit ignores and verbatim passwords" do
    data = CI::UserData.new
    data.allow_plaintext_passwords = true
    data.extra["apt"] = YAML::Any.new("x")
    data.extra["runcmd_typo"] = YAML::Any.new("y")
    data.hostname = "a"
    data.fqdn = "a.example"
    user = CI::User.new("u")
    user.passwd = "plaintext"
    data.users << user
    data.chpasswd = CI::Chpasswd.new([CI::ChpasswdUser.new("root", "pw", "hashed")])
    warnings = data.warnings
    warnings.should contain(%(user-data key "apt" is ignored by nuageinit))
    warnings.should contain(%(user-data key "runcmd_typo" is ignored by nuageinit))
    warnings.any?(&.includes?("hostname is ignored when fqdn")).should be_true
    warnings.any?(&.includes?("user u: passwd is not a crypt hash")).should be_true
    warnings.any?(&.includes?("chpasswd user root")).should be_true
    messages = capture_warnings { data.to_yaml }
    messages.size.should eq(warnings.size)
  end

  it "writes an explicitly empty users list given through extra" do
    data = CI::UserData.new
    data.extra["users"] = YAML::Any.new([] of YAML::Any)
    YAML.parse(data.to_yaml)["users"].as_a.should be_empty
  end

  it "finds unsupported top-level keys in a document" do
    CI::UserData.unsupported_keys("#cloud-config\nhostname: a\napt:\n  x: y\nbootcmd: [a]\nsnap: {}\n")
      .should eq(["apt", "snap"])
  end
end

describe FreeBSD::CloudInit::MetaData do
  it "writes instance-id, hostname and keys" do
    meta = CI::MetaData.new("iid-1", local_hostname: "vm0", public_keys: ["ssh-ed25519 AAAA k"])
    parsed = YAML.parse(meta.to_yaml)
    parsed["instance-id"].as_s.should eq("iid-1")
    parsed["local-hostname"].as_s.should eq("vm0")
    parsed["public_keys"][0].as_s.should eq("ssh-ed25519 AAAA k")
    meta.to_yaml.should_not start_with("---")
  end

  it "warns about extra keys" do
    meta = CI::MetaData.new("iid-1")
    meta.extra["dsmode"] = YAML::Any.new("net")
    meta.warnings.should eq([%(meta-data key "dsmode" is ignored by nuageinit)])
  end
end

describe FreeBSD::CloudInit::NetworkConfig do
  it "writes version 2 ethernets with the nuageinit keys" do
    config = CI::NetworkConfig.new
    config.ethernet("vtnet0", dhcp4: true, mtu: 1400)
    static = config.ethernet("vtnet1", addresses: ["192.0.2.10/24", "2001:db8::10/64"],
      gateway4: "192.0.2.1", match_macaddress: "52:54:00:12:34:56", set_name: "lan0")
    static.nameserver_addresses << "192.0.2.53"
    static.nameserver_search << "example.org"
    parsed = YAML.parse(config.to_yaml)
    parsed["version"].as_i.should eq(2)
    parsed["ethernets"]["vtnet0"]["dhcp4"].as_bool.should be_true
    parsed["ethernets"]["vtnet0"]["mtu"].as_i.should eq(1400)
    lan = parsed["ethernets"]["vtnet1"]
    lan["match"]["macaddress"].as_s.should eq("52:54:00:12:34:56")
    lan["set-name"].as_s.should eq("lan0")
    lan["addresses"].as_a.map(&.as_s).should eq(["192.0.2.10/24", "2001:db8::10/64"])
    lan["nameservers"]["addresses"][0].as_s.should eq("192.0.2.53")
    lan["nameservers"]["search"][0].as_s.should eq("example.org")
    lan["gateway4"].as_s.should eq("192.0.2.1")
    config.warnings.should be_empty
  end

  it "warns about what nuageinit skips" do
    config = CI::NetworkConfig.new
    entry = config.ethernet("em0", dhcp4: true, addresses: ["192.0.2.2/24"])
    entry.extra["dhcp6"] = YAML::Any.new(true)
    config.ethernet("em1", gateway4: "192.0.2.1", set_name: "x")
    warnings = config.warnings
    warnings.should contain("ethernets.em0.dhcp6 is ignored by nuageinit")
    warnings.any?(&.includes?("dhcp4 wins")).should be_true
    warnings.any?(&.includes?("em1.set-name only takes effect")).should be_true
    warnings.any?(&.includes?("em1: gateways and nameservers")).should be_true
  end

  it "embeds into user-data under network:" do
    data = CI::UserData.new
    config = CI::NetworkConfig.new
    config.ethernet("vtnet0", dhcp4: true)
    data.network = config
    parsed = YAML.parse(data.to_yaml)
    parsed["network"]["version"].as_i.should eq(2)
    parsed["network"]["ethernets"]["vtnet0"]["dhcp4"].as_bool.should be_true
  end

  it "flags unsupported sections of raw documents" do
    CI::NetworkConfig.unsupported_sections("version: 1\nconfig:\n- type: physical\n")
      .should eq(["network config version 1 is not read by nuageinit (it needs version 2 `ethernets`)"])
    CI::NetworkConfig.unsupported_sections("version: 2\nethernets: {}\nbridges: {}\n")
      .should eq([%(network section "bridges" is ignored by nuageinit)])
  end
end

describe FreeBSD::CloudInit::Seed do
  {% if flag?(:freebsd) %}
    it "builds an iso9660 image labelled cidata with lower-case files" do
      data = CI::UserData.new
      data.hostname = "vm0"
      config = CI::NetworkConfig.new
      config.ethernet("vtnet0", dhcp4: true)
      seed = CI::Seed.new(CI::MetaData.new("iid-1", local_hostname: "vm0"), data, config)
      image = seed.to_slice
      String.new(image[16 * 2048 + 1, 5]).should eq("CD001")
      String.new(image[16 * 2048 + 40, 6]).should eq("CIDATA")

      bodies = {} of String => String
      FreeBSD::Archive::Reader.open(IO::Memory.new(image)) do |archive|
        archive.each_entry do |entry|
          bodies[entry.path.lstrip("./")] = archive.gets_to_end if entry.file?
        end
      end
      bodies.keys.sort!.should eq(["meta-data", "network-config", "user-data"])
      bodies["meta-data"].should eq(seed.files["meta-data"])
      bodies["user-data"].should start_with("#cloud-config\n")
      YAML.parse(bodies["network-config"])["ethernets"]["vtnet0"]["dhcp4"].as_bool.should be_true
    end

    it "is a valid ISO for file(1) and bsdtar, written without makefs" do
      with_tmpdir do |dir|
        path = File.join(dir, "seed.iso")
        CI::Seed.new("instance-id: x\n", "#!/bin/sh\necho hi\n").write_file(path)
        output = IO::Memory.new
        Process.run("/usr/bin/file", ["-b", path], output: output)
        output.to_s.should contain("ISO 9660 CD-ROM filesystem data")
        output.to_s.should contain("'CIDATA")
        listing = IO::Memory.new
        Process.run("/usr/bin/bsdtar", ["-tf", path], output: listing)
        listing.to_s.should contain("user-data")
        listing.to_s.should contain("meta-data")
        Dir.children(dir).should eq(["seed.iso"])
      end
    end

    it "takes raw user-data and vendor-data and warns about unrunnable user-data" do
      seed = CI::Seed.new("instance-id: x\n", "just text", vendor_data: "#cloud-config\n")
      messages = capture_warnings { seed.files }
      messages.any?(&.includes?("does not start with #cloud-config")).should be_true
      seed.files.keys.should eq(["meta-data", "user-data", "vendor-data"])
    end
  {% end %}
end

describe "FreeBSD::CloudInit.rearm" do
  it "creates /firstboot and removes host keys, authorized keys and the cache" do
    with_tmpdir do |root|
      ["etc/ssh", "root/.ssh", "home/alice/.ssh", "home/bob", "var/cache/nuageinit", "etc"].each do |dir|
        Dir.mkdir_p(File.join(root, dir))
      end
      File.write(File.join(root, "etc/ssh/ssh_host_ed25519_key"), "k")
      File.write(File.join(root, "etc/ssh/ssh_host_ed25519_key.pub"), "p")
      File.write(File.join(root, "etc/ssh/sshd_config"), "keep")
      File.write(File.join(root, "root/.ssh/authorized_keys"), "old")
      File.write(File.join(root, "home/alice/.ssh/authorized_keys"), "old")
      File.write(File.join(root, "var/cache/nuageinit/runcmds"), "x")
      File.write(File.join(root, "etc/hostid"), "id")

      result = CI.rearm(root)
      result.firstboot.should be_true
      File.exists?(File.join(root, "firstboot")).should be_true
      Dir.children(File.join(root, "etc/ssh")).should eq(["sshd_config"])
      File.exists?(File.join(root, "root/.ssh/authorized_keys")).should be_false
      File.exists?(File.join(root, "home/alice/.ssh/authorized_keys")).should be_false
      Dir.children(File.join(root, "var/cache/nuageinit")).should be_empty
      File.exists?(File.join(root, "etc/hostid")).should be_true
      result.host_keys.sort!.should eq(["/etc/ssh/ssh_host_ed25519_key", "/etc/ssh/ssh_host_ed25519_key.pub"])
      result.authorized_keys.sort!.should eq(["/home/alice/.ssh/authorized_keys", "/root/.ssh/authorized_keys"])

      CI.rearm(root, hostid: true)
      File.exists?(File.join(root, "etc/hostid")).should be_false
    end
  end

  it "honours the options and is idempotent on a bare root" do
    with_tmpdir do |root|
      CI.rearm(root, host_keys: false, authorized_keys: false, clean_cache: false)
      CI.rearm(root)
      File.exists?(File.join(root, "firstboot")).should be_true
    end
  end

  it "rejects a missing root" do
    expect_raises(CI::ValidationError) { CI.rearm("/nonexistent-root-dir") }
  end
end
