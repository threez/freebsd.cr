require "./spec_helper"

private alias CI = FreeBSD::CloudInit

private NUAGEINIT = "/usr/libexec/nuageinit"

# True when flua can load lyaml (some hosts lack its C module).
private def lyaml_works? : Bool
  return false unless File.exists?(NUAGEINIT) && File.exists?("/usr/libexec/flua")
  Process.run("/usr/libexec/flua", ["-e", %(require("lyaml").load("a: b"))],
    output: Process::Redirect::Close, error: Process::Redirect::Close).success?
end

# Cross-check: feed the generated seed files to the real nuageinit with a
# fake root (NUAGE_FAKE_ROOTDIR) and see what it writes.
describe "FreeBSD::CloudInit with /usr/libexec/nuageinit" do
  it "applies the generated seed to a fake root" do
    pending!("nuageinit or its lyaml module is not available") unless lyaml_works?
    with_tmpdir do |dir|
      seed_dir = File.join(dir, "seed")
      root = File.join(dir, "root")
      Dir.mkdir_p(seed_dir)
      Dir.mkdir_p(File.join(root, "etc"))

      data = CI::UserData.new
      data.hostname = "vm0.example.org"
      data.runcmd << "echo hi"
      data.write_files << CI::WriteFile.new("/etc/motd", "hello\n")
      # An empty users list: no default user, so no pw(8) with a fake root.
      data.extra["users"] = YAML::Any.new([] of YAML::Any)
      net = CI::NetworkConfig.new
      net.ethernet("vtnet0", addresses: ["192.0.2.10/24"], gateway4: "192.0.2.1")
      seed = CI::Seed.new(CI::MetaData.new("iid-1"), data, net)
      seed.files.each { |name, content| File.write(File.join(seed_dir, name), content) }

      error = IO::Memory.new
      status = Process.run(NUAGEINIT, [seed_dir, "nocloud"],
        env: {"NUAGE_FAKE_ROOTDIR" => root, "NUAGE_RUN_TESTS" => "1"},
        output: Process::Redirect::Close, error: error)
      status.success?.should be_true, "nuageinit failed: #{error}"
      File.read(File.join(root, "etc/rc.conf.d/hostname")).should contain("vm0.example.org")
      File.read(File.join(root, "etc/rc.conf.d/network")).should contain("ifconfig_vtnet0=")
      File.read(File.join(root, "etc/rc.conf.d/network")).should contain("192.0.2.10/24")
      File.read(File.join(root, "etc/rc.conf.d/routing")).should contain("192.0.2.1")
      File.read(File.join(root, "etc/motd")).should eq("hello\n")
      File.read(File.join(root, "var/cache/nuageinit/runcmds")).should contain("echo hi")
    end
  end
end
