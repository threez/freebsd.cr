require "./spec_helper"

# Root-only (CI): the kernel's VM objects, cross-checked against bhyvectl(8).
describe "FreeBSD::Bhyve::VM (root)" do
  it "creates, lists, inspects and destroys a VM" do
    pending!(BHYVE_SKIP) unless BHYVE_ROOT
    FreeBSD::Bhyve.available?.should be_true
    name = test_vm("vm")
    vm = FreeBSD::Bhyve::VM.create(name)
    begin
      vm.name.should eq(name)
      FreeBSD::Bhyve.exists?(name).should be_true
      FreeBSD::Bhyve::VM.names.should contain(name)
      FreeBSD::Bhyve.all.map(&.name).should contain(name)
      FreeBSD::Bhyve.find(name).try(&.name).should eq(name)
      File.exists?("/dev/vmm/#{name}").should be_true
      expect_raises(FreeBSD::Bhyve::ExistsError) { FreeBSD::Bhyve::VM.create(name) }

      vm.memory.should eq(0)
      vm.active_cpus.should be_empty
      topology = vm.topology
      topology.sockets.should be >= 1
      topology.max_cpus.should be >= 1
      stats = vm.stats(0)
      stats.should_not be_empty
      bhyvectl = IO::Memory.new
      Process.run("/usr/sbin/bhyvectl", ["--get-stats", "--vm=#{name}"], output: bhyvectl).success?.should be_true
      stats.keys.first(3).each { |desc| bhyvectl.to_s.should contain(desc) }

      vm.rtc_time = Time.unix(1_700_000_000)
      (vm.rtc_time.to_unix - 1_700_000_000).abs.should be <= 2
    ensure
      vm.destroy
    end
    FreeBSD::Bhyve.exists?(name).should be_false
    FreeBSD::Bhyve.find(name).should be_nil
    expect_raises(FreeBSD::Bhyve::NotFoundError) { FreeBSD::Bhyve::VM.open(name) }
    expect_raises(FreeBSD::Bhyve::InvalidError) { vm.memory }
  end

  it "reads and writes vCPU registers, descriptors, capabilities and x2APIC state" do
    pending!(BHYVE_SKIP) unless BHYVE_ROOT
    name = test_vm("vcpu")
    vm = FreeBSD::Bhyve::VM.create(name)
    begin
      cpu = vm.vcpu(0)
      cpu.id.should eq(0)
      expect_raises(FreeBSD::Bhyve::InvalidError, /out of range/) { vm.vcpu(vm.topology.max_cpus.to_i) }

      cpu[:rip] = 0x1234
      cpu[:rax] = 0xdead_beef
      cpu[:rip].should eq(0x1234)
      cpu.registers[FreeBSD::Bhyve::Register::Rax].should eq(0xdead_beef)
      cpu.registers.size.should be > 30
      cpu[:rip]?.should eq(0x1234)
      bhyvectl = IO::Memory.new
      Process.run("/usr/sbin/bhyvectl", ["--vm=#{name}", "--cpu=0", "--get-rip"], output: bhyvectl).success?.should be_true
      bhyvectl.to_s.should contain("0x0000000000001234")

      descriptor = FreeBSD::Bhyve::Descriptor.new(0x10000_u64, 0xffff_u32, 0x93_u32)
      cpu.set_descriptor(:ds, descriptor)
      cpu.descriptor(:ds).base.should eq(0x10000)
      cpu.descriptor(:ds).limit.should eq(0xffff)
      expect_raises(FreeBSD::Bhyve::InvalidError, /no descriptor/) { cpu.descriptor(:rip) }

      caps = cpu.capabilities
      caps.should_not be_empty
      caps.has_key?(FreeBSD::Bhyve::Capability::HaltExit).should be_true
      cpu.set_capability(:halt_exit, true)
      cpu.capability(:halt_exit).should be_true
      cpu.set_capability(:halt_exit, false)
      cpu.capability(:halt_exit).should be_false
      FreeBSD::Bhyve::Capability::HaltExit.kernel_name.should eq("hlt_exit")

      cpu.x2apic = true
      cpu.x2apic?.should be_true
      cpu.x2apic = false
      cpu.x2apic?.should be_false
    ensure
      vm.destroy
    end
  end

  it "sets up guest memory, maps it, and reads and writes it" do
    pending!(BHYVE_SKIP) unless BHYVE_ROOT
    name = test_vm("mem")
    vm = FreeBSD::Bhyve::VM.create(name)
    begin
      vm.memory_segments.should be_empty
      vm.memory_map.should be_empty
      size = 16_u64 * 1024 * 1024
      vm.setup_memory(size)
      vm.memory.should eq(size)

      segment = vm.memory_segments.first
      segment.id.should eq(0)
      segment.kind.system_memory?.should be_true
      segment.domain.should eq(0)
      segment.size.should eq(size)

      map = vm.memory_map
      map.size.should eq(1)
      map[0].address.should eq(0)
      map[0].size.should eq(size)
      map[0].writable?.should be_true
      vm.wired?.should be_false
      bhyvectl = IO::Memory.new
      Process.run("/usr/sbin/bhyvectl", ["--vm=#{name}", "--get-memmap"], output: bhyvectl).success?.should be_true
      bhyvectl.to_s.should_not be_empty

      # across a page boundary
      vm.write_memory(0x1ffe, "hello".to_slice)
      String.new(vm.read_memory(0x1ffe, 5)).should eq("hello")
      vm.read_memory(0, 0).should be_empty
      expect_raises(FreeBSD::Bhyve::InvalidError, /not in guest system memory/) { vm.read_memory(size - 2, 4) }
      expect_raises(FreeBSD::Bhyve::InvalidError, /not in guest system memory/) { vm.write_memory(size, Bytes.new(1)) }
    ensure
      vm.destroy
    end
  end

  it "reads and writes the RTC NVRAM" do
    pending!(BHYVE_SKIP) unless BHYVE_ROOT
    name = test_vm("nvram")
    vm = FreeBSD::Bhyve::VM.create(name)
    begin
      vm.set_rtc_nvram(0x40, 0x5a_u8)
      vm.rtc_nvram(0x40).should eq(0x5a)
      bhyvectl = IO::Memory.new
      Process.run("/usr/sbin/bhyvectl", ["--vm=#{name}", "--get-rtc-nvram", "--rtc-nvram-offset=0x40"], output: bhyvectl).success?.should be_true
      bhyvectl.to_s.downcase.should contain("0x5a")
      expect_raises(FreeBSD::Bhyve::InvalidError) { vm.rtc_nvram(0x1000) }
      expect_raises(FreeBSD::Bhyve::InvalidError, /bus\/slot\/function/) { vm.unassign_pptdev("ppt0") }
    ensure
      vm.destroy
    end
  end

  it "rejects invalid names" do
    expect_raises(FreeBSD::Bhyve::InvalidError) { FreeBSD::Bhyve::VM.create("a/b") }
    expect_raises(FreeBSD::Bhyve::InvalidError) { FreeBSD::Bhyve::VM.open("") }
    FreeBSD::Bhyve.find("a/b").should be_nil
  end
end
