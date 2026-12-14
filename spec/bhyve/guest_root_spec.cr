require "./spec_helper"

# Root-only (CI): real guests. The CI VM exposes nested virtualization and
# installs the bhyve-firmware package; a guest without disks boots the
# UEFI firmware into its shell, printing to the serial console.
private def uefi_spec(name : String, &)
  FreeBSD::Bhyve.spec(name) do |spec|
    spec.cpus 2
    spec.memory "256M"
    spec.uefi
    spec.console :stdio
    spec.vmexit_on_hlt
    yield spec
  end
end

private def start_capturing(spec : FreeBSD::Bhyve::Spec) : {FreeBSD::Bhyve::Guest, IO::Memory}
  reader, writer = IO.pipe
  console = IO::Memory.new
  spawn do
    buffer = Bytes.new(4096)
    while (count = reader.read(buffer)) > 0
      console.write(buffer[0, count])
    end
  rescue IO::Error
  end
  guest = FreeBSD::Bhyve.start(spec, output: writer)
  writer.close
  {guest, console}
end

private def wait_for(console : IO::Memory, pattern : Regex, timeout : Time::Span = 120.seconds) : Bool
  deadline = Time.utc + timeout
  until console.to_s.matches?(pattern)
    return false if Time.utc > deadline
    sleep 200.milliseconds
  end
  true
end

private def eventually(timeout : Time::Span = 30.seconds, & : -> Bool) : Bool
  deadline = Time.utc + timeout
  until yield
    return false if Time.utc > deadline
    sleep 200.milliseconds
  end
  true
end

private def firmware? : Bool
  File.exists?(FreeBSD::Bhyve::UEFI_FIRMWARE)
end

describe "FreeBSD::Bhyve::Guest (root)" do
  it "boots the UEFI firmware, shows its console, and powers off" do
    pending!(BHYVE_GUESTS_SKIP) unless BHYVE_GUESTS
    pending!("no UEFI firmware (pkg install bhyve-firmware)") unless firmware?
    name = test_vm("uefi")
    guest, console = start_capturing(uefi_spec(name) do |spec|
      # an rctl rule for the bhyve process (up to 4 host cores, log beyond)
      spec.limit :pcpu, 400, action: :log if FreeBSD::Rctl.enabled?
      # and cpusets: the whole process on the host CPUs, vCPU 0 pinned
      spec.host_cpus FreeBSD::Cpuset.cpus
      spec.pin 0, FreeBSD::Cpuset.cpus.first
    end)
    begin
      guest.running?.should be_true
      guest.name.should eq(name)
      FreeBSD::Bhyve.exists?(name).should be_true
      vm = guest.vm
      vm.memory.should eq(256_u64 * 1024 * 1024)
      vm.topology.cpus.should be >= 1
      vm.active_cpus.should contain(0)

      wait_for(console, /UEFI|Shell|BdsDxe/).should be_true
      # the firmware brings the second vCPU up after the first
      eventually { vm.active_cpus == [0, 1] }.should be_true
      vm.stats(0).values.sum.should be > 0
      guest.cpuset.cpus.should eq(FreeBSD::Cpuset.cpus)
      if FreeBSD::Rctl.enabled?
        guest.rctl.rules.map(&.to_s).should eq(["process:#{guest.pid}:pcpu:log=400"])
        guest.rctl.usage[FreeBSD::Rctl::Resource::Memoryuse].should be > 0
      end

      guest.poweroff
      finished(guest).should eq(FreeBSD::Bhyve::ExitReason::PoweredOff)
      guest.running?.should be_false
      FreeBSD::Bhyve.exists?(name).should be_true # the VM outlives bhyve
      vm.close
    ensure
      guest.destroy
    end
    FreeBSD::Bhyve.exists?(name).should be_false
  end

  it "reports resets, kills and destroys on power-off" do
    pending!(BHYVE_GUESTS_SKIP) unless BHYVE_GUESTS
    pending!("no UEFI firmware") unless firmware?

    name = test_vm("reset")
    guest, _console = start_capturing(uefi_spec(name) { })
    begin
      guest.reset
      finished(guest).should eq(FreeBSD::Bhyve::ExitReason::Rebooted)
    ensure
      guest.destroy
    end

    name = test_vm("kill")
    guest, _console = start_capturing(uefi_spec(name) { })
    guest.kill
    finished(guest).should eq(FreeBSD::Bhyve::ExitReason::Killed)
    FreeBSD::Bhyve.exists?(name).should be_true
    guest.destroy
    FreeBSD::Bhyve.exists?(name).should be_false

    name = test_vm("dop")
    guest, console = start_capturing(uefi_spec(name, &.destroy_on_poweroff))
    wait_for(console, /UEFI|Shell|BdsDxe/).should be_true # let the firmware settle
    guest.poweroff
    finished(guest).should eq(FreeBSD::Bhyve::ExitReason::PoweredOff)
    FreeBSD::Bhyve.exists?(name).should be_false
  end

  it "inspects a running guest's vCPUs and memory, and stops vCPUs for a debugger" do
    pending!(BHYVE_GUESTS_SKIP) unless BHYVE_GUESTS
    pending!("no UEFI firmware") unless firmware?
    name = test_vm("inspect")
    guest, console = start_capturing(uefi_spec(name) { })
    begin
      wait_for(console, /UEFI|Shell|BdsDxe/).should be_true
      vm = guest.vm
      vm.memory_segments.map(&.kind).should contain(FreeBSD::Bhyve::MemorySegmentKind::BootRom)
      vm.memory_map.select(&.kind.system_memory?).sum(&.size).should eq(256_u64 * 1024 * 1024)
      vm.vcpus.map(&.id).should contain(0)
      vm.vcpu(0)[:cr0].bit(0).should eq(1) # the firmware runs in protected mode
      vm.read_memory(0, 4096).size.should eq(4096)

      vm.suspend_cpus
      eventually { vm.debug_cpus == vm.active_cpus }.should be_true
      rip = vm.vcpu(0)[:rip]
      sleep 100.milliseconds
      vm.vcpu(0)[:rip].should eq(rip) # stopped
      vm.resume_cpus
      vm.debug_cpus.should be_empty

      vm.vcpu(0).suspend
      vm.debug_cpus.should eq([0])
      vm.vcpu(0).resume
      vm.debug_cpus.should be_empty
      vm.close
      guest.poweroff
      finished(guest).should eq(FreeBSD::Bhyve::ExitReason::PoweredOff)
    ensure
      guest.destroy
    end
  end

  it "restarts a rebooting guest with Bhyve.run until it powers off" do
    pending!(BHYVE_GUESTS_SKIP) unless BHYVE_GUESTS
    pending!("no UEFI firmware") unless firmware?
    name = test_vm("run")
    starts = 0
    # Bhyve.run waits without a timeout: destroying the VM ends bhyve
    done = Channel(Nil).new(1)
    spawn do
      select
      when done.receive
      when timeout(180.seconds)
        STDERR.puts "bhyve #{name} still runs; destroying it"
        FreeBSD::Bhyve.find(name).try(&.destroy)
      end
    end
    reason = FreeBSD::Bhyve.run(uefi_spec(name) { }, output: Process::Redirect::Close) do |guest|
      starts += 1
      guest.running?.should be_true
      starts == 1 ? guest.reset : guest.poweroff
    end
    done.send(nil)
    reason.should eq(FreeBSD::Bhyve::ExitReason::PoweredOff)
    starts.should eq(2)
    FreeBSD::Bhyve.exists?(name).should be_false
  end

  it "runs ephemeral guests and refuses to start a VM twice" do
    pending!(BHYVE_GUESTS_SKIP) unless BHYVE_GUESTS
    pending!("no UEFI firmware") unless firmware?
    name = test_vm("eph")
    spec = uefi_spec(name) { }
    FreeBSD::Bhyve.with(spec, output: Process::Redirect::Close) do |guest|
      guest.running?.should be_true
      expect_raises(FreeBSD::Bhyve::ExistsError) { FreeBSD::Bhyve.start(spec) }
    end
    FreeBSD::Bhyve.exists?(name).should be_false
  end

  it "raises GuestError with bhyve's message when the guest cannot start" do
    pending!(BHYVE_GUESTS_SKIP) unless BHYVE_GUESTS
    name = test_vm("bad")
    spec = FreeBSD::Bhyve.spec(name) do
      bootrom "/nonexistent/firmware.fd"
      console :stdio
    end
    error = expect_raises(FreeBSD::Bhyve::GuestError) { FreeBSD::Bhyve.start(spec, output: Process::Redirect::Close) }
    (error.message || "").should contain("bhyve #{name}")
    FreeBSD::Bhyve.find(name).try(&.destroy)
  end
end
