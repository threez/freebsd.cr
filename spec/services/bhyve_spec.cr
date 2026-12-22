require "../spec_helper"
require "../privsep/spec_helper"
require "file_utils"
require "../../src/freebsd/services/bhyve"

private alias BSvc = FreeBSD::Services::Bhyve
private alias BApi = FreeBSD::Services::Bhyve::Api

private def bhyve_policy(**options) : BSvc::Policy
  defaults = {name: /[a-z][a-z0-9-]{0,30}/, disk: BSvc::Policy.zvol("tank/vm"), bridge: "vmswitch",
              tap_description_prefix: "cr-test:", cpus: 1..8, memory_min: "128M", memory_max: "8G",
              max_guests: 2, seed_dir: "/var/empty"}
  BSvc::Policy.new(**defaults.merge(options))
end

private def bhyve_client(policy : BSvc::Policy) : BApi::Client
  a, b = seqpacket_pair
  limits = FreeBSD::Privsep::Limits.new(error_budget: 1000, error_rate: 1000)
  FreeBSD::Privsep::Edge.new(b, peer: "main", local: "bhyve", limits: limits, dispatcher: BSvc::Server.new(policy)).start
  BApi::Client.new(FreeBSD::Privsep::Edge.new(a, peer: "bhyve", local: "main", limits: limits).start)
end

private def machine(name : String = "t1", cpus : Int32 = 2, memory : String = "1G", mac : String = "58:9c:fc:00:00:01", tap : String = "tap0")
  BSvc::Machine.new(name, cpus, memory, mac, tap)
end

describe FreeBSD::Services::Bhyve do
  describe BSvc::Policy do
    it "validates the configuration" do
      expect_raises(ArgumentError) { BSvc::Policy.new(memory_min: "2G", memory_max: "1G") }
      expect_raises(ArgumentError) { BSvc::Policy.new(memory_max: "lots") }
      expect_raises(ArgumentError) { BSvc::Policy.new(bridge: "bad name") }
      expect_raises(ArgumentError) { BSvc::Policy.new(seed_dir: "relative") }
      expect_raises(ArgumentError) { BSvc::Policy.new(cpus: 0..4) }
    end

    it "has a lifecycle: adopt by default, tied on request, adopt: as the older spelling" do
      bhyve_policy.lifecycle.should eq(BSvc::Policy::Lifecycle::Adopt)
      bhyve_policy(lifecycle: :tied).lifecycle.should eq(BSvc::Policy::Lifecycle::Tied)
      bhyve_policy(adopt: false).adopt?.should be_false
      bhyve_policy(adopt: true).adopt?.should be_true
      expect_raises(ArgumentError) { bhyve_policy(lifecycle: :nope) }
    end

    it "parses sizes" do
      BSvc::Policy.parse_size?("2G").should eq(2_u64 << 30)
      BSvc::Policy.parse_size?("512m").should eq(512_u64 << 20)
      BSvc::Policy.parse_size?("1024").should eq(1024)
      ["", "0", "-1G", "1.5G", "G", "1 G", "99999999999999999T"].each { |text| BSvc::Policy.parse_size?(text).should be_nil }
    end

    it "checks a machine and says what is wrong" do
      policy = bhyve_policy
      policy.check!(machine).should eq(1_u64 << 30)
      {
        {machine(name: "T1"), "invalid guest name"},
        {machine(name: "a/b"), "invalid guest name"},
        {machine(name: ""), "invalid guest name"},
        {machine(cpus: 0), "cpus out of range (1..8)"},
        {machine(cpus: 9), "cpus out of range (1..8)"},
        {machine(memory: "64M"), "memory out of range (128M..8G)"},
        {machine(memory: "16G"), "memory out of range (128M..8G)"},
        {machine(memory: "much"), "invalid memory size"},
        {machine(mac: "58:9c:fc:00:00"), "invalid MAC address"},
        {machine(mac: "59:9c:fc:00:00:01"), "a multicast MAC address cannot be a guest's"},
        {machine(tap: "em0"), "invalid tap name"},
        {machine(tap: "tap0; reboot"), "invalid tap name"},
      }.each do |bad, reason|
        expect_raises(BApi::Invalid) { policy.check!(bad) }.reason.should eq(reason)
      end
    end

    it "builds the guest's spec itself: disk, console, firmware, rctl" do
      policy = bhyve_policy
      spec = policy.spec(machine, 1_u64 << 30, "/var/empty/t1.iso")
      config = spec.to_config
      config["cpus"].should eq("2")
      config["memory.size"].should eq((1 << 30).to_s)
      config["lpc.com1.path"].should eq("/dev/nmdm-t1A")
      config["bootrom"].should contain("BHYVE_UEFI")
      spec.disks.should eq(["/dev/zvol/tank/vm/t1"])
      config.values.should contain("/var/empty/t1.iso")
      config.values.should contain("58:9c:fc:00:00:01")
      spec.limits.map(&.resource.to_s).sort!.should eq(["Memoryuse", "Nthr", "Openfiles", "Pcpu"])
      bhyve_policy(rctl: false).spec(machine, 1_u64 << 30, "/x.iso").limits.should be_empty
    end
  end

  it_on_capsicum "denies everything without a configuration" do
    with_trap_capture do |_traps|
      client = bhyve_client(BSvc::Policy.new)
      null = File.open("/dev/null")
      begin
        expect_raises(BApi::Invalid) { client.start(machine, null) }.reason.should eq("the bhyve service is not configured")
        expect_raises(BApi::Invalid) { client.console("t1") }
        expect_raises(BApi::Invalid) { client.stop("t1", 1, false) }
        expect_raises(BApi::Invalid) { client.destroy("t1") }
        client.running.should be_empty
        client.shutdown_all.should be_nil
      ensure
        null.close
      end
    end
  end

  it_on_capsicum "refuses a bad machine before anything is touched" do
    with_trap_capture do |_traps|
      client = bhyve_client(bhyve_policy)
      null = File.open("/dev/null")
      begin
        expect_raises(BApi::Invalid) { client.start(machine(cpus: 99), null) }.reason.should eq("cpus out of range (1..8)")
        expect_raises(BApi::Invalid) { client.start(machine(name: "../x"), null) }.reason.should eq("invalid guest name")
        expect_raises(BApi::Invalid) { client.console("BAD") }.reason.should eq("invalid guest name")
        expect_raises(BApi::Invalid) { client.stop("t1", 700, false) }.reason.should eq("timeout_seconds out of range (0..600)")
        client.stop("t1", 1, false).should be_true # nothing runs under that name
        client.running.should be_empty
      ensure
        null.close
      end
    end
  end

  it_on_capsicum "refuses a tap that is not the guest's before it starts anything" do
    with_trap_capture do |_traps|
      client = bhyve_client(bhyve_policy)
      null = File.open("/dev/null")
      begin
        expect_raises(BApi::Invalid) { client.start(machine(tap: "tap9999"), null) }.reason.should eq("tap9999 is not the tap of t1")
      ensure
        null.close
      end
    end
  end

  it "saves a machine and rebuilds the guest's spec from it, refusing a mismatch" do
    dir = File.join(Dir.tempdir, "crmach#{Random.rand(100_000)}")
    Dir.mkdir(dir, 0o700)
    begin
      server = BSvc::Server.new(bhyve_policy(seed_dir: dir, lifecycle: :tied))
      server.saved_spec("t1").should be_nil
      server.save_machine(machine("t1", cpus: 3))
      spec = server.saved_spec("t1").not_nil!
      spec.name.should eq("t1")
      spec.to_args(nil).join(" ").should contain("cpus=3")
      server.saved_spec("t2").should be_nil
      File.write(File.join(dir, "t2.json"), File.read(File.join(dir, "t1.json")))
      server.saved_spec("t2").should be_nil
    ensure
      FileUtils.rm_rf(dir)
    end
  end

  {% if flag?(:freebsd) %}
    it "copies the seed into a root-only directory, and refuses any other" do
      next unless LibC.getuid == 0
      dir = File.join(Dir.tempdir, "crseed#{Random.rand(100_000)}")
      Dir.mkdir(dir, 0o700)
      begin
        server = BSvc::Server.new(bhyve_policy(seed_dir: dir))
        src = File.tempfile("seed")
        src.print("image")
        src.rewind
        server.copy_seed("t1", src)
        File.read(File.join(dir, "t1.iso")).should eq("image")
        File.chmod(dir, 0o755)
        src.rewind
        with_trap_capture do |_traps|
          expect_raises(BApi::Failed) { server.copy_seed("t1", src) }
        end
        src.delete
      ensure
        FileUtils.rm_rf(dir)
      end
    end

    it "hands over the host end of the console, raw and non-blocking" do
      next unless LibC.getuid == 0
      FreeBSD::Kld.ensure_loaded("nmdm")
      with_trap_capture do |_traps|
        client = bhyve_client(bhyve_policy)
        name = "crtest#{Random.rand(100_000)}"
        host = client.console(name)
        begin
          guest_end = File.open("/dev/nmdm-#{name}A", "r+", blocking: true)
          begin
            guest_end.write("hi\n".to_slice)
            guest_end.flush
            buffer = Bytes.new(16)
            sleep 100.milliseconds
            String.new(buffer[0, host.read(buffer)]).should contain("hi")
          ensure
            guest_end.close
          end
        ensure
          host.close
        end
      end
    end
  {% end %}
end
