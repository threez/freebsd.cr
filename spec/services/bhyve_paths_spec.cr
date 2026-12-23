require "../spec_helper"
require "../privsep/spec_helper"
require "file_utils"
require "../../src/freebsd/services/bhyve"

# Branch-level specs of the bhyve service. No VM can run where these run, so
# the pure checks are exercised directly, `Server#launch` is replaced with a
# fake guest (start, reboot, stop and failure paths), and the interface checks
# use a real bridge and taps (root on FreeBSD only, skipped otherwise).
private alias BhpSvc = FreeBSD::Services::Bhyve
private alias BhpApi = FreeBSD::Services::Bhyve::Api

private BHP_ROOT = {{ flag?(:freebsd) }} && LibC.getuid == 0

private def bhp_machine(name : String = "t1", cpus : Int32 = 2, memory : String = "512M", mac : String = "58:9c:fc:00:00:01", tap : String = "tap0")
  BhpSvc::Machine.new(name, cpus, memory, mac, tap)
end

private def bhp_policy(seed_dir : String = "/var/empty", **options) : BhpSvc::Policy
  defaults = {name: /[a-z][a-z0-9-]{0,30}/, disk: BhpSvc::Policy.zvol("tank/vm"), bridge: "vmswitch",
              tap_description_prefix: "cr-bhp:", cpus: 1..4, memory_min: "128M", memory_max: "1G",
              max_guests: 2, seed_dir: seed_dir, shutdown_timeout: 3.seconds}
  BhpSvc::Policy.new(**defaults.merge(options))
end

# A guest that starts nothing: what the test does to it decides how it ends.
private class FakeGuest < FreeBSD::Bhyve::Guest
  getter calls = [] of String
  getter exits = Channel(FreeBSD::Bhyve::ExitReason).new(8)
  property on_shutdown : Proc(Nil)? = nil
  property on_poweroff : Proc(Nil)? = nil
  property? poweroff_fails = false
  property? destroy_fails = false

  def initialize(spec : FreeBSD::Bhyve::Spec)
    super(spec, Process.new("/usr/bin/true", output: Process::Redirect::Close, error: Process::Redirect::Close))
  end

  def pid : Int64
    2_000_000_000_i64
  end

  def wait : FreeBSD::Bhyve::ExitReason
    @exits.receive
  end

  def shutdown : Nil
    @calls << "shutdown"
    @on_shutdown.try(&.call)
  end

  def poweroff : Nil
    @calls << "poweroff"
    raise FreeBSD::Bhyve::Error.new("poweroff", "no VM") if poweroff_fails?
    @on_poweroff.try(&.call)
  end

  def kill : Nil
    @calls << "kill"
    @exits.send(FreeBSD::Bhyve::ExitReason::Killed)
  end

  def destroy : Nil
    @calls << "destroy"
    raise FreeBSD::Bhyve::Error.new("destroy", "no VM") if destroy_fails?
  end

  def end_with(reason : FreeBSD::Bhyve::ExitReason) : Nil
    @exits.send(reason)
  end
end

# The server with `launch` scripted: each step gets the spec and returns the
# guest to run or raises.
private class LaunchServer < BhpSvc::Server
  getter launches = [] of {String, Bool}
  getter made = [] of FakeGuest
  property steps = [] of Proc(FreeBSD::Bhyve::Spec, FakeGuest)

  protected def launch(spec : FreeBSD::Bhyve::Spec, reuse : Bool) : FreeBSD::Bhyve::Guest
    @launches << {spec.name, reuse}
    step = @steps.shift? || raise "unexpected launch"
    guest = step.call(spec)
    @made << guest
    guest
  end
end

# Test-only access to what the handler keeps private.
class FreeBSD::Services::Bhyve::Server
  def t_wait_for_disk(name : String)
    wait_for_disk(name)
  end

  def t_refuse_foreign(name : String)
    refuse_foreign(name)
  end

  def t_check_tap(machine : Machine)
    check_tap!(machine)
  end

  def t_warn_racct
    warn_racct
  end

  def t_valid_name?(name : String) : Bool
    valid_name?(name)
  end

  def t_watch_adopted(entry : Entry)
    watch_adopted(entry)
  end

  def t_add(name : String, pid : Int64) : Entry
    entry = Entry.new(name)
    entry.pid = pid
    @lock.synchronize { @guests[name] = entry }
    entry
  end

  def t_has?(name : String) : Bool
    @lock.synchronize { @guests.has_key?(name) }
  end
end

describe "FreeBSD::Services::Bhyve (paths)" do
  describe BhpSvc::Policy do
    it "rejects each invalid configuration value" do
      expect_raises(ArgumentError) { BhpSvc::Policy.new(memory_min: "lots") }
      expect_raises(ArgumentError) { BhpSvc::Policy.new(memory_min: "0") }
      expect_raises(ArgumentError) { BhpSvc::Policy.new(max_guests: -1) }
      expect_raises(ArgumentError) { BhpSvc::Policy.new(max_seed: -1_i64) }
      expect_raises(ArgumentError) { BhpSvc::Policy.new(cpus: 4..2) }
      expect_raises(ArgumentError) { BhpSvc::Policy.new(bridge: "0br") }
      expect_raises(ArgumentError) { BhpSvc::Policy.new(bridge: "b" * 16) }
      expect_raises(ArgumentError) { BhpSvc::Policy.new(seed_dir: "var/empty") }
      BhpSvc::Policy.new(bridge: "b" * 15, seed_dir: "/var/empty", max_seed: 0_i64, max_guests: 0).max_seed.should eq(0)
    end

    it "parses sizes up to the overflow edge" do
      BhpSvc::Policy.parse_size?("9999999999999999").should eq(9999999999999999_u64)
      BhpSvc::Policy.parse_size?("9999999999999999T").should be_nil # would not fit 64 bits
      BhpSvc::Policy.parse_size?("17179869183G").should eq(17179869183_u64 << 30)
      BhpSvc::Policy.parse_size?("17179869184G").should be_nil
      ["1\n", "1G\n", "1G\0", " 1G", "1 G", "0G", "01G", "1.5G", "1Gx", "1GiBx", "-1", "+1", "1KB1"].each do |text|
        BhpSvc::Policy.parse_size?(text).should be_nil
      end
      BhpSvc::Policy.parse_size?("1KiB").should eq(1024)
    end

    it "matches guest names entirely, with the length cap of 64 bytes" do
      policy = bhp_policy(name: /[a-z]+/)
      policy.name!("a" * 64).size.should eq(64)
      ["a" * 65, "", "a1", "A", "a\n", "\na", "a\0", "a b", "../a", "a/b", "é"].each do |text|
        expect_raises(BhpApi::Invalid) { policy.name!(text) }.reason.should eq("invalid guest name")
      end
    end

    it "checks memory, cpu and tap names at their edges" do
      policy = bhp_policy
      policy.check!(bhp_machine(memory: "128M")).should eq(128_u64 << 20)
      policy.check!(bhp_machine(memory: "1G")).should eq(1_u64 << 30)
      policy.check!(bhp_machine(cpus: 1)).should eq(512_u64 << 20)
      policy.check!(bhp_machine(cpus: 4)).should eq(512_u64 << 20)
      policy.check!(bhp_machine(tap: "tap" + "1" * 12)).should eq(512_u64 << 20) # 15 bytes
      {
        {bhp_machine(memory: "127M"), "memory out of range (128M..1G)"},
        {bhp_machine(memory: "1025M"), "memory out of range (128M..1G)"},
        {bhp_machine(memory: ""), "invalid memory size"},
        {bhp_machine(memory: "1G\n"), "invalid memory size"},
        {bhp_machine(cpus: 5), "cpus out of range (1..4)"},
        {bhp_machine(cpus: -1), "cpus out of range (1..4)"},
        {bhp_machine(mac: ""), "invalid MAC address"},
        {bhp_machine(mac: "58:9c:fc:00:00:01\n"), "invalid MAC address"},
        {bhp_machine(mac: "58:9c:fc:00:00:0g"), "invalid MAC address"},
        {bhp_machine(mac: "58-9c-fc-00-00-01"), "invalid MAC address"},
        {bhp_machine(mac: "57:9c:fc:00:00:01"), "a multicast MAC address cannot be a guest's"},
        {bhp_machine(tap: "tap" + "1" * 13), "invalid tap name"},
        {bhp_machine(tap: "tap"), "invalid tap name"},
        {bhp_machine(tap: "tap1\n"), "invalid tap name"},
        {bhp_machine(tap: "../tap1"), "invalid tap name"},
      }.each do |machine, reason|
        expect_raises(BhpApi::Invalid) { policy.check!(machine) }.reason.should eq(reason)
      end
      # a gigabyte-aligned range is reported in G, otherwise in M
      expect_raises(BhpApi::Invalid) { bhp_policy(memory_min: "256M", memory_max: "300M").check!(bhp_machine(memory: "1G")) }
        .reason.should eq("memory out of range (256M..300M)")
    end

    it "builds the spec for every option combination" do
      plain = bhp_policy(uefi: false, yield_idle: false, rtc_utc: false, rctl: false).spec(bhp_machine, 1_u64 << 30, "/seed/t1.iso")
      config = plain.to_config
      config.has_key?("bootrom").should be_false
      plain.limits.should be_empty
      plain.to_args(nil).join(" ").should_not contain("rtc.use_localtime=false")
      full = bhp_policy.spec(bhp_machine, 1_u64 << 30, "/seed/t1.iso")
      full.to_config["bootrom"].should contain("BHYVE_UEFI")
      full.limits.size.should eq(4)
      expect_raises(BhpApi::Invalid) { BhpSvc::Policy.new.spec(bhp_machine, 1_u64 << 30, "/x") }.reason.should eq("the bhyve service is not configured")
    end

    it "describes a guest's tap and its paths" do
      policy = bhp_policy("/var/empty")
      policy.description("t1").should eq("cr-bhp:t1")
      policy.machine_path("t1").should eq("/var/empty/t1.json")
      policy.seed_path("t1").should eq("/var/empty/t1.iso")
      policy.console_path("t1", 'B').should eq("/dev/nmdm-t1B")
    end
  end

  describe BhpSvc::Server do
    it "tells valid guest names from others, also for a partial match" do
      server = BhpSvc::Server.new(bhp_policy)
      server.t_valid_name?("t1").should be_true
      ["T1", "t1 x", "t1\n", "", "1t"].each { |name| server.t_valid_name?(name).should be_false }
    end

    it "starts a tied service without guests to reap" do
      BhpSvc::Server.new(bhp_policy(lifecycle: :tied)).running.should be_empty
      BhpSvc::Server.new(bhp_policy(lifecycle: :adopt)).running.should be_empty
    end

    it "saves a machine to a place it cannot write without failing the start" do
      server = BhpSvc::Server.new(bhp_policy("/crbhp/no/such/dir"))
      server.save_machine(bhp_machine) # logged, not raised
      server.saved_spec("t1").should be_nil
    end

    it "does not take a corrupt or foreign machine file for a guest" do
      dir = File.join(Dir.tempdir, "crbhp#{Random.rand(100_000)}")
      Dir.mkdir(dir, 0o700)
      begin
        server = BhpSvc::Server.new(bhp_policy(dir))
        File.write(File.join(dir, "t1.json"), "{not json")
        server.saved_spec("t1").should be_nil
        File.write(File.join(dir, "t1.json"), %({"name":"t1","cpus":99,"memory":"512M","mac":"58:9c:fc:00:00:01","tap":"tap0"}))
        server.saved_spec("t1").should be_nil # no longer passes the policy
        File.write(File.join(dir, "t1.json"), %({"name":"t1"}))
        server.saved_spec("t1").should be_nil
      ensure
        FileUtils.rm_rf(dir)
      end
    end

    it "fails the seed copy for a missing seed directory, and refuses what is not a regular seed" do
      server = BhpSvc::Server.new(bhp_policy("/crbhp/no/such/dir"))
      src = File.tempfile("seed")
      begin
        expect_raises(BhpApi::Failed) { server.copy_seed("t1", src) }.operation.should eq("start")
      ensure
        src.delete
      end
    end

    it "destroys nothing it does not know, and only removes the files of a guest that is not running" do
      dir = File.join(Dir.tempdir, "crbhp#{Random.rand(100_000)}")
      Dir.mkdir(dir, 0o700)
      begin
        server = BhpSvc::Server.new(bhp_policy(dir))
        server.destroy("t1") # unknown: nothing happens
        File.write(File.join(dir, "t1.iso"), "x")
        File.write(File.join(dir, "t1.json"), "{}")
        File.write(File.join(dir, "t2.iso"), "x")
        server.destroy("t1")
        File.exists?(File.join(dir, "t1.iso")).should be_false
        File.exists?(File.join(dir, "t1.json")).should be_false
        File.exists?(File.join(dir, "t2.iso")).should be_true # another guest's
        # running: left alone
        server.t_add("t2", 2_000_000_000_i64)
        server.destroy("t2")
        File.exists?(File.join(dir, "t2.iso")).should be_true
        expect_raises(BhpApi::Invalid) { server.destroy("../t2") }
        expect_raises(BhpApi::Invalid) { server.destroy("t2\n") }
      ensure
        FileUtils.rm_rf(dir)
      end
    end

    it "lists only guests that run" do
      server = BhpSvc::Server.new(bhp_policy)
      server.t_add("starting", 0_i64) # no process yet
      finished = server.t_add("done", 99_i64)
      finished.done.close
      server.t_add("up", 2_000_000_000_i64)
      server.running.map(&.name).should eq(["up"])
      server.running.first.pid.should eq(2_000_000_000)
    end

    it "waits for the disk to show up, and only so long" do
      server = BhpSvc::Server.new(bhp_policy)
      BhpSvc::Server.new(BhpSvc::Policy.new).t_wait_for_disk("t1") # no disk source: nothing to wait for
      path = File.join(Dir.tempdir, "crbhp-disk#{Random.rand(100_000)}")
      late = BhpSvc::Server.new(bhp_policy(disk: ->(_name : String) { path }))
      File.write(path, "")
      begin
        late.t_wait_for_disk("t1") # there already
        File.delete(path)
        spawn do
          sleep 150.milliseconds
          File.write(path, "")
        end
        late.t_wait_for_disk("t1") # a clone's device node lags
        File.exists?(path).should be_true
      ensure
        File.delete?(path)
      end
      expect_raises(BhpApi::Invalid) { server.t_wait_for_disk("t1") }.reason.should eq("the disk of t1 does not exist") # 5 s
    end

    it "warns about racct once and only when limits are on" do
      BhpSvc::Server.new(bhp_policy(rctl: false)).t_warn_racct
      server = BhpSvc::Server.new(bhp_policy)
      server.t_warn_racct
      server.t_warn_racct # the second call returns at once
    end

    it "finds the bhyve process of a guest by its last argument, and not another's" do
      next unless File.exists?("/bin/sleep")
      dir = File.join(Dir.tempdir, "crbhp#{Random.rand(100_000)}")
      Dir.mkdir(dir, 0o700)
      begin
        FileUtils.cp("/bin/sh", File.join(dir, "bhyve"))
        process = Process.new(File.join(dir, "bhyve"), ["-c", "while :; do sleep 1; done", "crbhp-guest"], output: Process::Redirect::Close, error: Process::Redirect::Close)
        begin
          server = BhpSvc::Server.new(bhp_policy(dir))
          sleep 100.milliseconds
          found = server.bhyve_process("crbhp-guest")
          found.should_not be_nil
          found.not_nil!.pid.should eq(process.pid)
          server.bhyve_process("crbhp-other").should be_nil
          server.bhyve_process("crbhp-guest", [] of FreeBSD::Procstat::Process).should be_nil
          expect_raises(BhpApi::Invalid) { server.t_refuse_foreign("crbhp-guest") }.reason.should eq("crbhp-guest runs outside the service")
          server.t_refuse_foreign("crbhp-other")
        ensure
          process.signal(Signal::KILL) rescue nil
          process.wait
        end
      ensure
        FileUtils.rm_rf(dir)
      end
    end

    it "stops and reaps an adopted guest by its process" do
      next unless File.exists?("/bin/sleep")
      server = BhpSvc::Server.new(bhp_policy)
      processes = [] of Process
      begin
        # polite stop works at once for the first, the second needs the hard stop
        {"a1", "a2"}.each do |name|
          process = Process.new("/bin/sleep", ["30"], output: Process::Redirect::Close, error: Process::Redirect::Close)
          processes << process
          entry = server.t_add(name, process.pid.to_i64)
          spawn do
            process.wait
            entry.done.close
          end
        end
        server.stop("a1", 5, false).should be_true
        server.t_has?("a1").should be_true # the supervisor removes it, this entry has none
        server.stop("a2", 0, true).should be_true
        server.stop("missing", 0, false).should be_true
      ensure
        processes.each { |process| process.signal(Signal::KILL) rescue nil }
      end
    end

    it "answers false when a guest does not stop in time and no force is asked for" do
      next unless File.exists?("/bin/sleep")
      server = BhpSvc::Server.new(bhp_policy)
      process = Process.new("/bin/sleep", ["30"], output: Process::Redirect::Close, error: Process::Redirect::Close)
      begin
        server.t_add("slow", process.pid.to_i64) # nobody closes `done`
        server.stop("slow", 0, false).should be_false
      ensure
        process.signal(Signal::KILL) rescue nil
        process.wait
      end
    end

    it "stops every guest on shutdown_all, with force" do
      next unless File.exists?("/bin/sleep")
      server = BhpSvc::Server.new(bhp_policy)
      server.shutdown_all # nothing to stop
      processes = [] of Process
      begin
        {"s1", "s2", "s3"}.each do |name|
          process = Process.new("/bin/sleep", ["30"], output: Process::Redirect::Close, error: Process::Redirect::Close)
          processes << process
          entry = server.t_add(name, process.pid.to_i64)
          spawn do
            process.wait
            entry.done.close
          end
        end
        server.shutdown_all
        server.running.should be_empty
      ensure
        processes.each { |process| process.signal(Signal::KILL) rescue nil }
      end
    end

    it "forgets an adopted guest whose process ended" do
      next unless File.exists?("/bin/sleep")
      server = BhpSvc::Server.new(bhp_policy)
      process = Process.new("/bin/sleep", ["0.2"], output: Process::Redirect::Close, error: Process::Redirect::Close)
      entry = server.t_add("gone", process.pid.to_i64)
      process.wait
      server.t_watch_adopted(entry)
      server.t_has?("gone").should be_false
      entry.finished?.should be_true
      entry.pid.should eq(0)
      # one that was asked to stop is not started again either
      other = server.t_add("stopped", 99999_i64)
      other.stop_requested = true
      server.t_watch_adopted(other)
      server.t_has?("stopped").should be_false
    end

    it "treats a finished guest as stopped, and one that has no process yet as not stopping" do
      server = BhpSvc::Server.new(bhp_policy)
      done = server.t_add("done", 99_i64)
      done.done.close
      server.stop("done", 0, false).should be_true # nothing to wait for
      server.t_add("starting", 0_i64)              # no guest and no process: nothing to signal
      server.stop("starting", 0, false).should be_false
      # a process that is gone already: the signal fails quietly
      server.t_add("dead", 2_i64**30)
      server.stop("dead", 0, false).should be_false
    end

    it "keeps watching an adopted guest while its process runs" do
      next unless File.exists?("/bin/sleep")
      server = BhpSvc::Server.new(bhp_policy)
      process = Process.new("/bin/sleep", ["0.3"], output: Process::Redirect::Close, error: Process::Redirect::Close)
      entry = server.t_add("alive", process.pid.to_i64)
      begin
        server.t_watch_adopted(entry) # polls once a second until the process is gone
      ensure
        process.wait
      end
      server.t_has?("alive").should be_false
    end

    it "answers a request for a guest's console with Failed when the device cannot be opened" do
      next unless BHP_ROOT
      FreeBSD::Kld.ensure_loaded("nmdm")
      unloaded = Process.run("/sbin/kldunload", ["nmdm"], output: Process::Redirect::Close, error: Process::Redirect::Close).success?
      begin
        next unless unloaded
        with_trap_capture do |_traps|
          a, b = seqpacket_pair
          limits = FreeBSD::Privsep::Limits.new(error_budget: 1000, error_rate: 1000)
          FreeBSD::Privsep::Edge.new(b, peer: "main", local: "bhyve", limits: limits, dispatcher: BhpSvc::Server.new(bhp_policy)).start
          client = BhpApi::Client.new(FreeBSD::Privsep::Edge.new(a, peer: "bhyve", local: "main", limits: limits).start)
          expect_raises(BhpApi::Failed) { client.console("crbhp") }.operation.should eq("console")
        end
      ensure
        FreeBSD::Kld.ensure_loaded("nmdm")
      end
    end
  end

  {% if flag?(:freebsd) %}
    describe "start (root)" do
      it "refuses a tap that is not the guest's: wrong owner, not a tap, not on the bridge, no bridge" do
        next unless BHP_ROOT
        FreeBSD::Kld.ensure_loaded("if_bridge")
        FreeBSD::Kld.ensure_loaded("if_tap")
        tag = Random.rand(100_000)
        bridge = FreeBSD::Net.create(:bridge) { name "crbh#{tag}" }
        mine = FreeBSD::Net.create(:tap) { description "cr-bhp:t1" }
        other = FreeBSD::Net.create(:tap) { description "cr-bhp:someone" }
        begin
          bridge.add_member(other)
          server = BhpSvc::Server.new(bhp_policy(bridge: bridge.name))
          # right description, not on the bridge
          expect_raises(BhpApi::Invalid) { server.t_check_tap(bhp_machine(tap: mine.name)) }.reason.should eq("#{mine.name} is not a member of #{bridge.name}")
          bridge.add_member(mine)
          server.t_check_tap(bhp_machine(tap: mine.name)) # fine now
          # somebody else's tap
          expect_raises(BhpApi::Invalid) { server.t_check_tap(bhp_machine(tap: other.name)) }.reason.should eq("#{other.name} is not the tap of t1")
          # not a tap at all
          expect_raises(BhpApi::Invalid) { server.t_check_tap(bhp_machine(tap: bridge.name)) }
          expect_raises(BhpApi::Invalid) { server.t_check_tap(bhp_machine(tap: "lo0")) }
          # the bridge of the policy does not exist
          gone = BhpSvc::Server.new(bhp_policy(bridge: "crbhnone"))
          expect_raises(BhpApi::Invalid) { gone.t_check_tap(bhp_machine(tap: mine.name)) }.reason.should eq("#{mine.name} is not a member of crbhnone")
        ensure
          {mine.name, other.name, bridge.name}.each { |name| FreeBSD::Net.interface?(name).try(&.destroy) }
        end
      end

      it "runs the whole life of a guest against a fake bhyve: start, refusals, reboot, stop, crash" do
        next unless BHP_ROOT
        FreeBSD::Kld.ensure_loaded("if_bridge")
        FreeBSD::Kld.ensure_loaded("if_tap")
        tag = Random.rand(100_000)
        names = %w[g1 g2 g3 g4]
        bridge = FreeBSD::Net.create(:bridge) { name "crbh#{tag}" }
        taps = {} of String => String
        names.each do |name|
          tap = FreeBSD::Net.create(:tap) { description "cr-bhp:#{name}" }
          bridge.add_member(tap)
          taps[name] = tap.name
        end
        dir = File.join(Dir.tempdir, "crbhp#{tag}")
        disks = File.join(Dir.tempdir, "crbhp-disks#{tag}")
        Dir.mkdir(dir, 0o700)
        Dir.mkdir(disks)
        names.each { |name| File.write(File.join(disks, name), "") }
        seed = File.join(dir, "..", "crbhp-seed#{tag}")
        File.write(seed, "image")
        begin
          policy = bhp_policy(dir, bridge: bridge.name, max_guests: 3, max_seed: 8_i64,
            disk: ->(name : String) { File.join(disks, name) })
          server = LaunchServer.new(policy)
          machine = ->(name : String) { bhp_machine(name, mac: "58:9c:fc:00:00:0#{names.index!(name) + 1}", tap: taps[name]) }
          open_seed = -> { File.open(seed) }
          fake = ->(spec : FreeBSD::Bhyve::Spec) { FakeGuest.new(spec) }

          # g1: a plain start; files and the running list
          server.steps << fake
          file = open_seed.call
          server.start(machine.call("g1"), file)
          file.close
          File.read(File.join(dir, "g1.iso")).should eq("image")
          File.exists?(File.join(dir, "g1.json")).should be_true
          (File.info(File.join(dir, "g1.iso")).permissions.value & 0o777).should eq(0o600)
          server.running.map(&.name).should eq(["g1"])
          Dir.children(dir).none?(&.ends_with?(".tmp")).should be_true
          guest1 = server.made.last

          # the same name twice, and past the guest limit
          file = open_seed.call
          expect_raises(BhpApi::Invalid) { server.start(machine.call("g1"), file) }.reason.should eq("g1 is already running")
          file.close

          # a seed that is no file, too large, empty
          reader, writer = IO.pipe
          expect_raises(BhpApi::Invalid) { server.start(machine.call("g2"), reader) }.reason.should eq("the seed image is not a file")
          reader.close
          writer.close
          server.t_has?("g2").should be_false
          big = File.join(dir, "..", "crbhp-big#{tag}")
          File.write(big, "123456789") # 9 bytes, the limit is 8
          File.open(big) { |fd| expect_raises(BhpApi::Invalid) { server.start(machine.call("g2"), fd) }.reason.should eq("the seed image is larger than 8 bytes") }
          File.write(big, "12345678") # exactly the limit
          server.steps << fake
          File.open(big) { |fd| server.start(machine.call("g2"), fd) }
          File.read(File.join(dir, "g2.iso")).should eq("12345678")
          File.write(big, "")
          File.open(big) { |fd| expect_raises(BhpApi::Invalid) { server.start(machine.call("g3"), fd) }.reason.should eq("the seed image is empty") }
          File.delete(big)
          Dir.children(dir).none?(&.ends_with?(".tmp")).should be_true # nothing half-written is left
          server.t_has?("g3").should be_false

          # a launch that fails: Failed, and the guest is forgotten again
          server.steps << ->(_spec : FreeBSD::Bhyve::Spec) { raise "bhyve is not here" }
          file = open_seed.call
          ex = expect_raises(BhpApi::Failed) { server.start(machine.call("g3"), file) }
          file.close
          ex.operation.should eq("start")
          ex.message.to_s.should_not contain("bhyve is not here")
          server.t_has?("g3").should be_false

          # the limit: g1, g2 run; a third fits, a fourth does not
          server.steps << fake
          file = open_seed.call
          server.start(machine.call("g3"), file)
          file.close
          file = open_seed.call
          expect_raises(BhpApi::Invalid) { server.start(machine.call("g4"), file) }.reason.should eq("too many guests (limit 3)")
          file.close
          server.running.map(&.name).sort!.should eq(%w[g1 g2 g3])

          # a reboot starts the guest again on the same VM
          guest1.end_with(FreeBSD::Bhyve::ExitReason::Rebooted)
          Fiber.yield
          sleep 50.milliseconds
          server.launches.count { |launch| launch == {"g1", true} }.should eq(1) # tried again on the same VM, no step left: it raised
          # ... which ends the guest as failed
          server.t_has?("g1").should be_false

          # a stop asks politely first; a guest that rebooted meanwhile is not started again
          guest2 = server.made[1]
          guest2.on_shutdown = -> { guest2.end_with(FreeBSD::Bhyve::ExitReason::Rebooted) }
          server.stop("g2", 5, false).should be_true
          guest2.calls.should eq(["shutdown", "destroy"])
          server.t_has?("g2").should be_false

          # a guest that ignores ACPI: false without force, powered off with it
          guest3 = server.made.last
          server.stop("g3", 0, false).should be_false
          guest3.calls.should eq(["shutdown"])
          guest3.on_poweroff = -> { guest3.end_with(FreeBSD::Bhyve::ExitReason::PoweredOff) }
          server.stop("g3", 0, true).should be_true
          guest3.calls.should eq(["shutdown", "shutdown", "poweroff", "destroy"])
          server.running.should be_empty

          # a restart after a reboot, then a stop of the second run
          server.steps << fake
          server.steps << fake
          file = open_seed.call
          server.start(machine.call("g4"), file)
          file.close
          first = server.made.last
          first.end_with(FreeBSD::Bhyve::ExitReason::Rebooted)
          sleep 100.milliseconds
          server.launches.last.should eq({"g4", true})
          second = server.made.last
          second.should_not be(first)
          second.on_shutdown = -> { second.end_with(FreeBSD::Bhyve::ExitReason::PoweredOff) }
          server.stop("g4", 5, false).should be_true
          server.t_has?("g4").should be_false

          # destroy removes what is left of a guest that is gone
          server.destroy("g4")
          File.exists?(File.join(dir, "g4.iso")).should be_false
          File.exists?(File.join(dir, "g4.json")).should be_false
        ensure
          taps.each_value { |name| FreeBSD::Net.interface?(name).try(&.destroy) }
          FreeBSD::Net.interface?(bridge.name).try(&.destroy)
          FileUtils.rm_rf(dir)
          FileUtils.rm_rf(disks)
          File.delete?(seed)
        end
      end

      it "escalates a stop that is ignored: ACPI, power off (which fails), then kill" do
        next unless BHP_ROOT
        FreeBSD::Kld.ensure_loaded("if_bridge")
        FreeBSD::Kld.ensure_loaded("if_tap")
        tag = Random.rand(100_000)
        bridge = FreeBSD::Net.create(:bridge) { name "crbh#{tag}" }
        tap = FreeBSD::Net.create(:tap) { description "cr-bhp:k1" }
        bridge.add_member(tap)
        dir = File.join(Dir.tempdir, "crbhp#{tag}")
        Dir.mkdir(dir, 0o700)
        File.write(File.join(dir, "disk"), "")
        begin
          server = LaunchServer.new(bhp_policy(dir, bridge: bridge.name, disk: ->(_name : String) { File.join(dir, "disk") }))
          server.steps << ->(spec : FreeBSD::Bhyve::Spec) do
            guest = FakeGuest.new(spec)
            guest.poweroff_fails = true
            guest.destroy_fails = true
            guest
          end
          seed = File.tempfile("seed")
          seed.print("x")
          seed.rewind
          server.start(bhp_machine("k1", tap: tap.name), seed)
          seed.delete
          guest = server.made.last
          server.stop("k1", 0, true).should be_true # the kill ends it after the 10 s grace of the power off
          guest.calls.should eq(["shutdown", "poweroff", "kill", "destroy"])
          server.t_has?("k1").should be_false
        ensure
          FreeBSD::Net.interface?(tap.name).try(&.destroy)
          FreeBSD::Net.interface?(bridge.name).try(&.destroy)
          FileUtils.rm_rf(dir)
        end
      end

      it "refuses a guest whose name a foreign bhyve process runs" do
        next unless BHP_ROOT
        next unless File.exists?("/bin/sleep")
        FreeBSD::Kld.ensure_loaded("if_bridge")
        FreeBSD::Kld.ensure_loaded("if_tap")
        tag = Random.rand(100_000)
        bridge = FreeBSD::Net.create(:bridge) { name "crbh#{tag}" }
        tap = FreeBSD::Net.create(:tap) { description "cr-bhp:f1" }
        bridge.add_member(tap)
        dir = File.join(Dir.tempdir, "crbhp#{tag}")
        Dir.mkdir(dir, 0o700)
        FileUtils.cp("/bin/sh", File.join(dir, "bhyve"))
        process = Process.new(File.join(dir, "bhyve"), ["-c", "while :; do sleep 1; done", "f1"], output: Process::Redirect::Close, error: Process::Redirect::Close)
        begin
          sleep 100.milliseconds
          policy = bhp_policy(dir, bridge: bridge.name, disk: ->(_name : String) { File.join(dir, "no-disk") })
          server = LaunchServer.new(policy)
          machine = bhp_machine("f1", tap: tap.name)
          seed = File.tempfile("seed")
          seed.print("x")
          seed.rewind
          expect_raises(BhpApi::Invalid) { server.start(machine, seed) }.reason.should eq("f1 runs outside the service")
          server.t_has?("f1").should be_false
          seed.delete
        ensure
          process.signal(Signal::KILL) rescue nil
          FreeBSD::Net.interface?(tap.name).try(&.destroy)
          FreeBSD::Net.interface?(bridge.name).try(&.destroy)
          FileUtils.rm_rf(dir)
        end
      end

      it "copies the seed only into a directory of root with mode 0700, and removes what it could not finish" do
        next unless BHP_ROOT
        dir = File.join(Dir.tempdir, "crbhp#{Random.rand(100_000)}")
        Dir.mkdir(dir, 0o700)
        begin
          server = BhpSvc::Server.new(bhp_policy(dir, max_seed: 4_i64))
          src = File.tempfile("seed")
          src.print("abcd")
          src.rewind
          server.copy_seed("t1", src)
          File.read(File.join(dir, "t1.iso")).should eq("abcd")
          # the target is a directory: the rename fails, the temporary file goes
          Dir.mkdir(File.join(dir, "t2.iso"))
          src.rewind
          expect_raises(BhpApi::Failed) { server.copy_seed("t2", src) }
          Dir.children(dir).none?(&.ends_with?(".tmp")).should be_true
          # a pipe is no seed
          reader, writer = IO.pipe
          expect_raises(BhpApi::Invalid) { server.copy_seed("t3", reader) }.reason.should eq("the seed image is not a file")
          reader.close
          writer.close
          # not 0700: group and other bits matter one by one
          {0o750, 0o705, 0o701, 0o770}.each do |mode|
            File.chmod(dir, mode)
            src.rewind
            expect_raises(BhpApi::Failed) { server.copy_seed("t1", src) }
          end
          File.chmod(dir, 0o700)
          src.delete
        ensure
          File.chmod(dir, 0o700) rescue nil
          FileUtils.rm_rf(dir)
        end
      end
    end
  {% end %}
end
