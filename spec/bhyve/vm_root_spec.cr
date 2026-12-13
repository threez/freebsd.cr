require "./spec_helper"

# Root-only (CI): the kernel's VM objects, cross-checked against bhyvectl(8).
describe "FreeBSD::Bhyve::VM (root)" do
  it "creates, lists, inspects and destroys a VM" do
    pending!("requires root") unless BHYVE_ROOT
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

  it "rejects invalid names" do
    expect_raises(FreeBSD::Bhyve::InvalidError) { FreeBSD::Bhyve::VM.create("a/b") }
    expect_raises(FreeBSD::Bhyve::InvalidError) { FreeBSD::Bhyve::VM.open("") }
    FreeBSD::Bhyve.find("a/b").should be_nil
  end
end
