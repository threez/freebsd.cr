require "./spec_helper"

describe "FreeBSD::Cpuset CPU lists" do
  it "parses and formats cpuset(1) lists" do
    FreeBSD::Cpuset.list("0-3,6").should eq([0, 1, 2, 3, 6])
    FreeBSD::Cpuset.list(" 5, 1-2 ,1").should eq([1, 2, 5])
    FreeBSD::Cpuset.list(2..4).should eq([2, 3, 4])
    FreeBSD::Cpuset.list(7).should eq([7])
    FreeBSD::Cpuset.list([3, 1, 3]).should eq([1, 3])
    FreeBSD::Cpuset.list(Set{2, 0}).should eq([0, 2])
    FreeBSD::Cpuset.format([0, 1, 2, 3, 6, 8, 9]).should eq("0-3,6,8,9")
    FreeBSD::Cpuset.format([4]).should eq("4")
    FreeBSD::Cpuset.format([] of Int32).should eq("")
  end

  it "rejects bad lists" do
    ["", "a", "3-1", "1,,2", "-1"].each do |text|
      expect_raises(ArgumentError) { FreeBSD::Cpuset.list(text) }
    end
    expect_raises(ArgumentError) { FreeBSD::Cpuset.list(1024) }
  end

  it "converts masks" do
    mask = FreeBSD::Cpuset.to_mask([0, 63, 64, 1023], 1024)
    mask.size.should eq(16)
    mask[0].should eq(0x8000000000000001_u64)
    FreeBSD::Cpuset.from_mask(mask).should eq([0, 63, 64, 1023])
  end

  it "names targets and domain policies" do
    FreeBSD::Cpuset.process(42).to_s.should eq("process 42")
    FreeBSD::Cpuset.jail(3).to_s.should eq("jail 3")
    FreeBSD::Cpuset.set(1).kind.set?.should be_true
    FreeBSD::Cpuset::Domains.new(FreeBSD::Cpuset::Policy::FirstTouch, [0, 1]).to_s.should eq("first-touch:0,1")
  end
end

describe FreeBSD::Cpuset do
  it "reads this process's CPUs, set and domains" do
    {% if flag?(:freebsd) %}
      all = FreeBSD::Cpuset.cpus
      all.should_not be_empty
      me = FreeBSD::Cpuset.process
      me.cpus.should_not be_empty
      (me.cpus - me.available).should be_empty
      (me.available - all).should be_empty
      me.cpuset_id.should be >= 0
      FreeBSD::Cpuset.thread.cpus.should_not be_empty
      me.domains.domains.should_not be_empty
      FreeBSD::Cpuset.domain_count.should be >= 1
      FreeBSD::Cpuset.set(me.cpuset_id).cpus.should eq(me.available)
    {% else %}
      expect_raises(FreeBSD::Cpuset::UnsupportedPlatformError) { FreeBSD::Cpuset.cpus }
    {% end %}
  end

  it "pins a child process and reports errors" do
    {% if flag?(:freebsd) %}
      child = Process.new("/bin/sleep", ["30"])
      begin
        target = FreeBSD::Cpuset.process(child.pid)
        first = target.available.first
        target.cpus = first
        target.cpus.should eq([first])
        target.pin(target.available)
        target.cpus.should eq(target.available)
        expect_raises(FreeBSD::Cpuset::InvalidError) { target.cpus = 1023 }
        expect_raises(ArgumentError, /empty/) { target.pin([] of Int32) }
      ensure
        child.terminate rescue nil
        child.wait
      end
      expect_raises(FreeBSD::Cpuset::NotFoundError) { FreeBSD::Cpuset.process(99_999_999).cpus }
    {% end %}
  end

  it "creates a set for a child" do
    {% if flag?(:freebsd) %}
      code = in_child do
        before = FreeBSD::Cpuset.process.cpuset_id
        set = FreeBSD::Cpuset.create
        set.id != before && FreeBSD::Cpuset.process.cpuset_id == set.id ? 0 : 1
      end
      code.should eq(0)
    {% end %}
  end

  it "records CPUs in jail and bhyve specs" do
    spec = FreeBSD::Jail.spec("web") { path "/"; cpus "0-1", domains: 0, policy: :first_touch }
    spec.cpu_list.should eq([0, 1])
    spec.params.map(&.first).should eq(["name", "path"])

    vm = FreeBSD::Bhyve.spec("pinned") do
      cpus 2
      memory "256M"
      pin 0, 2
      pin 1, "4-5"
      host_cpus 2..5
    end
    vm.to_config["vcpu.0.cpuset"].should eq("2")
    vm.to_config["vcpu.1.cpuset"].should eq("4,5")
    vm.host_cpu_list.should eq([2, 3, 4, 5])
    expect_raises(FreeBSD::Bhyve::InvalidError) { FreeBSD::Bhyve.spec("bad") { pin(-1, 0) } }
  end

  it "matches bhyve's own reading of -p" do
    {% if flag?(:freebsd) %}
      pending!("no bhyve") unless File.exists?(FreeBSD::Bhyve::BHYVE)
      output = IO::Memory.new
      Process.run(FreeBSD::Bhyve::BHYVE, ["-c", "2", "-m", "256M", "-p", "0:1", "-p", "1:3", "-p", "1:4",
                                          "-o", "config.dump=true", "pinned"], output: output, error: output)
      dump = output.to_s.lines.select(&.starts_with?("vcpu."))
      vm = FreeBSD::Bhyve.spec("pinned") { cpus 2; memory "256M"; pin 0, 1; pin 1, [3, 4] }
      dump.sort.should eq(vm.to_config.select { |key, _| key.starts_with?("vcpu.") }.map { |key, value| "#{key}=#{value}" }.sort)
    {% end %}
  end
end
