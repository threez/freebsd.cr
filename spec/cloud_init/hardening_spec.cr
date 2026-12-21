require "./spec_helper"

private alias CI = FreeBSD::CloudInit

# A "host" directory that must never change, next to a clone root the
# guest controls.
private def with_clone(&)
  with_tmpdir do |base|
    root = File.join(base, "clone")
    host = File.join(base, "host")
    Dir.mkdir_p(root)
    Dir.mkdir_p(File.join(host, ".ssh"))
    File.write(File.join(host, ".ssh/authorized_keys"), "HOST-KEY")
    Dir.mkdir_p(File.join(host, "ssh"))
    File.write(File.join(host, "ssh/ssh_host_rsa_key"), "HOST-HOSTKEY")
    Dir.mkdir_p(File.join(host, "cache"))
    File.write(File.join(host, "cache/precious"), "HOST-CACHE")
    File.write(File.join(host, "passwd"), "HOST-PASSWD")
    File.write(File.join(host, "hostid"), "HOST-ID")
    yield root, host
  end
end

private def host_untouched(host : String) : Nil
  File.read(File.join(host, ".ssh/authorized_keys")).should eq("HOST-KEY")
  File.read(File.join(host, "ssh/ssh_host_rsa_key")).should eq("HOST-HOSTKEY")
  File.read(File.join(host, "cache/precious")).should eq("HOST-CACHE")
  File.read(File.join(host, "passwd")).should eq("HOST-PASSWD")
  File.read(File.join(host, "hostid")).should eq("HOST-ID")
end

describe "FreeBSD::CloudInit.rearm on a hostile root" do
  it "does not follow home/x -> a directory outside the root" do
    with_clone do |root, host|
      Dir.mkdir_p(File.join(root, "home"))
      File.symlink(host, File.join(root, "home/x"))
      expect_raises(FreeBSD::SafeFS::Error) { CI.rearm(root) }
      host_untouched(host)
      File.exists?(File.join(root, "firstboot")).should be_false
    end
  end

  it "does not follow root -> outside" do
    with_clone do |root, host|
      File.symlink(host, File.join(root, "root"))
      expect_raises(FreeBSD::SafeFS::Error) { CI.rearm(root) }
      host_untouched(host)
    end
  end

  it "does not follow a symlinked .ssh below a home" do
    with_clone do |root, host|
      Dir.mkdir_p(File.join(root, "home/evil"))
      File.symlink(File.join(host, ".ssh"), File.join(root, "home/evil/.ssh"))
      expect_raises(FreeBSD::SafeFS::Error) { CI.rearm(root) }
      host_untouched(host)
    end
  end

  it "does not follow etc/ssh -> outside, nor etc -> outside" do
    with_clone do |root, host|
      Dir.mkdir_p(File.join(root, "etc"))
      File.symlink(File.join(host, "ssh"), File.join(root, "etc/ssh"))
      expect_raises(FreeBSD::SafeFS::Error) { CI.rearm(root) }
      host_untouched(host)
    end
    with_clone do |root, host|
      File.symlink(host, File.join(root, "etc"))
      expect_raises(FreeBSD::SafeFS::Error) { CI.rearm(root, hostid: true) }
      host_untouched(host)
    end
  end

  it "does not follow var/cache/nuageinit -> outside" do
    with_clone do |root, host|
      Dir.mkdir_p(File.join(root, "var/cache"))
      File.symlink(File.join(host, "cache"), File.join(root, "var/cache/nuageinit"))
      expect_raises(FreeBSD::SafeFS::Error) { CI.rearm(root) }
      host_untouched(host)
    end
  end

  it "does not write through /firstboot -> a file outside" do
    with_clone do |root, host|
      File.symlink(File.join(host, "passwd"), File.join(root, "firstboot"))
      expect_raises(FreeBSD::SafeFS::Error) { CI.rearm(root) }
      host_untouched(host)
    end
  end

  it "unlinks a symlinked authorized_keys without touching its target" do
    with_clone do |root, host|
      Dir.mkdir_p(File.join(root, "root/.ssh"))
      File.symlink(File.join(host, ".ssh/authorized_keys"), File.join(root, "root/.ssh/authorized_keys"))
      result = CI.rearm(root)
      result.authorized_keys.should eq(["/root/.ssh/authorized_keys"])
      File.symlink?(File.join(root, "root/.ssh/authorized_keys")).should be_false
      host_untouched(host)
    end
  end

  it "does not delete a host key that is a symlink target" do
    with_clone do |root, host|
      Dir.mkdir_p(File.join(root, "etc/ssh"))
      File.symlink(File.join(host, "ssh/ssh_host_rsa_key"), File.join(root, "etc/ssh/ssh_host_rsa_key"))
      CI.rearm(root)
      Dir.children(File.join(root, "etc/ssh")).should be_empty
      host_untouched(host)
    end
  end

  it "rejects a NUL byte in the root" do
    expect_raises(CI::ValidationError) { CI.rearm("/tmp\0/x") }
  end

  it "keeps working on a normal tree with the stock /home -> usr/home link" do
    with_tmpdir do |root|
      Dir.mkdir_p(File.join(root, "usr/home/alice/.ssh"))
      File.write(File.join(root, "usr/home/alice/.ssh/authorized_keys"), "old")
      Dir.mkdir_p(File.join(root, "usr/home/bob"))
      File.write(File.join(root, "usr/home/.plainfile"), "x")
      File.symlink("usr/home", File.join(root, "home"))
      result = CI.rearm(root)
      result.authorized_keys.should eq(["/home/alice/.ssh/authorized_keys"])
      File.exists?(File.join(root, "usr/home/alice/.ssh/authorized_keys")).should be_false
      File.exists?(File.join(root, "firstboot")).should be_true
    end
  end

  it "removes subdirectories in the cache and refuses nothing else" do
    with_tmpdir do |root|
      Dir.mkdir_p(File.join(root, "var/cache/nuageinit/sub/deeper"))
      File.write(File.join(root, "var/cache/nuageinit/sub/deeper/x"), "x")
      File.write(File.join(root, "var/cache/nuageinit/runcmds"), "x")
      result = CI.rearm(root)
      result.cache.sort!.should eq(["/var/cache/nuageinit/runcmds", "/var/cache/nuageinit/sub"])
      Dir.children(File.join(root, "var/cache/nuageinit")).should be_empty
    end
  end
end

describe "FreeBSD::CloudInit::Seed#write_file hardening" do
  it "writes with mode 0600 by default and honours mode:" do
    with_tmpdir do |dir|
      path = File.join(dir, "seed.iso")
      seed = CI::Seed.new("instance-id: x\n", "#cloud-config\n")
      seed.write_file(path)
      File.info(path).permissions.value.should eq(0o600)
      seed.write_file(path, mode: 0o640)
      File.info(path).permissions.value.should eq(0o640)
      Dir.children(dir).should eq(["seed.iso"])
    end
  end

  it "does not write through a symlink at the target or at a guessable temp name" do
    with_tmpdir do |dir|
      victim = File.join(dir, "victim")
      File.write(victim, "PRECIOUS")
      path = File.join(dir, "seed.iso")
      File.symlink(victim, path)
      seed = CI::Seed.new("instance-id: x\n", "#cloud-config\n")
      expect_raises(FreeBSD::SafeFS::Error) { seed.write_file(path) }
      File.read(victim).should eq("PRECIOUS")

      File.delete(path)
      File.symlink(victim, "#{path}.tmp#{Process.pid}")
      seed.write_file(path)
      File.read(victim).should eq("PRECIOUS")
      File.exists?(path).should be_true
    end
  end
end

describe "FreeBSD::CloudInit::UserData warnings for secrets in the seed" do
  it "warns about plain_text_passwd, type text and ssh_keys" do
    data = CI::UserData.new
    data.allow_plaintext_passwords = true
    data.allow_private_keys = true
    user = CI::User.new("u")
    user.plain_text_passwd = "hunter2"
    data.users << user
    data.chpasswd = CI::Chpasswd.new([CI::ChpasswdUser.new("root", "pw")])
    data.ssh_keys["ed25519_private"] = "-----BEGIN-----"
    warnings = data.warnings
    warnings.any?(&.includes?("plain_text_passwd is stored in clear text")).should be_true
    warnings.any?(&.includes?("chpasswd user root: the password (type text)")).should be_true
    warnings.any?(&.includes?("private host keys")).should be_true
  end
end

describe "FreeBSD::CloudInit::Seed wiping" do
  it "zeroes the image buffer after with_image, also when the block raises" do
    seed = CI::Seed.new("instance-id: x\n", "#cloud-config\n")
    kept = Bytes.empty
    seed.with_image do |image|
      image.size.should be > 0
      String.new(image).includes?("instance-id: x").should be_true
      kept = image
    end
    kept.all?(&.zero?).should be_true

    kept2 = Bytes.empty
    expect_raises(Exception, "boom") do
      seed.with_image do |image|
        kept2 = image
        raise "boom"
      end
    end
    kept2.all?(&.zero?).should be_true
  end

  it "Seed.wipe zeroes a slice and leaves a read-only one alone" do
    bytes = Bytes[1, 2, 3, 4]
    CI::Seed.wipe(bytes)
    bytes.all?(&.zero?).should be_true
    CI::Seed.wipe(Bytes.empty)
    literal = Bytes.new(2, 7_u8, read_only: true)
    CI::Seed.wipe(literal)
    literal[0].should eq(7_u8)
  end

  it "does not regrow the in-memory buffer for a normal seed (image still valid)" do
    seed = CI::Seed.new("instance-id: x\n", "#cloud-config\n")
    image = seed.to_slice
    image.size.should be < (1 << 20)
    image.size.should be > 32768
    CI::Seed.wipe(image)
  end

  it "keeps Crypt.sha512 correct after wiping its work buffer" do
    FreeBSD::Crypt.sha512("pw", "saltsalt").should eq(FreeBSD::Crypt.sha512("pw", "saltsalt"))
    FreeBSD::Crypt.sha512("pw", "saltsalt").should start_with("$6$saltsalt$")
  end
end

describe "FreeBSD::CloudInit::UserData refuses secrets by default" do
  it "refuses plain_text_passwd, a non-hash passwd and chpasswd text passwords" do
    plain = CI::User.new("u")
    plain.plain_text_passwd = "hunter2"
    verbatim = CI::User.new("v")
    verbatim.passwd = "hunter2"
    [
      ->(d : CI::UserData) { d.users << plain },
      ->(d : CI::UserData) { d.users << verbatim },
      ->(d : CI::UserData) { d.chpasswd = CI::Chpasswd.new([CI::ChpasswdUser.new("root", "pw")]) },
    ].each do |setup|
      data = CI::UserData.new
      setup.call(data)
      expect_raises(CI::PlaintextPasswordError) { data.to_yaml }
      expect_raises(CI::PlaintextPasswordError) { CI::Seed.new(CI::MetaData.new("i-1"), data).files }
      data.allow_plaintext_passwords = true
      data.to_yaml.should start_with("#cloud-config")
    end
  end

  it "accepts hashes, locked markers and RANDOM without opt-in" do
    data = CI::UserData.new
    hashed = CI::User.new("u")
    hashed.passwd = "$6$salt$abcdefghijklmnopqrstuv"
    locked = CI::User.new("l")
    locked.passwd = "*"
    data.users << hashed << locked
    data.chpasswd = CI::Chpasswd.new([CI::ChpasswdUser.new("root", "RANDOM"), CI::ChpasswdUser.new("a", "$6$s$abcdefghijklmnopqrstuv")])
    data.to_yaml.should start_with("#cloud-config")
  end

  it "refuses private host keys without allow_private_keys, accepts public ones" do
    data = CI::UserData.new
    data.ssh_keys["ed25519_public"] = "ssh-ed25519 AAAA"
    data.to_yaml.should contain("ed25519_public")
    data.ssh_keys["ed25519_private"] = "-----BEGIN-----"
    expect_raises(CI::PrivateKeyError) { data.to_yaml }
    data.allow_private_keys = true
    data.to_yaml.should contain("ed25519_private")
  end
end
