require "./spec_helper"

# Root-only (CI): restricting sets and jails.
describe "FreeBSD::Cpuset (root)" do
  it "creates a restricted set for a child, which cannot widen it" do
    pending!("requires root") unless CPUSET_ROOT
    first = FreeBSD::Cpuset.cpus.first
    code = in_child do
      set = FreeBSD::Cpuset.create(first)
      next 1 unless set.cpus == [first] && FreeBSD::Cpuset.process.cpus == [first]
      next 2 unless FreeBSD::Cpuset.process.available == [first]
      begin
        FreeBSD::Cpuset.process.cpus = FreeBSD::Cpuset.cpus
        FreeBSD::Cpuset.cpus.size > 1 ? 3 : 0 # widening beyond the set fails
      rescue FreeBSD::Cpuset::Error
        0
      end
    end
    code.should eq(0)
  end

  it "moves a process into another set" do
    pending!("requires root") unless CPUSET_ROOT
    child = Process.new("/bin/sleep", ["30"])
    begin
      code = in_child do
        set = FreeBSD::Cpuset.create
        FreeBSD::Cpuset.process(child.pid).assign(set.id)
        FreeBSD::Cpuset.process(child.pid).cpuset_id == set.id ? 0 : 1
      end
      code.should eq(0)
    ensure
      child.terminate rescue nil
      child.wait
    end
  end
end

describe "FreeBSD::Jail with CPUs (root)" do
  it "bounds a jail to its CPUs from the start" do
    pending!("requires root") unless CPUSET_ROOT
    first = FreeBSD::Cpuset.cpus.first
    spec = FreeBSD::Jail.spec("crspec_cpus_#{Process.pid}") do
      path "/"
      ip4 :disable
      cpus first
    end
    FreeBSD::Jail.with(spec) do |jail|
      jail.cpuset.cpus.should eq([first])
      output = IO::Memory.new
      jail.run("/usr/bin/cpuset", ["-g"], output: output).success?.should be_true
      output.to_s.should contain("mask: #{first}\n")

      jail.cpuset.cpus = FreeBSD::Cpuset.cpus # widen it again at runtime
      jail.cpuset.cpus.should eq(FreeBSD::Cpuset.cpus)
    end
  end

  it "removes the jail when its CPUs are refused" do
    pending!("requires root") unless CPUSET_ROOT
    name = "crspec_badcpus_#{Process.pid}"
    expect_raises(FreeBSD::Cpuset::Error) do
      FreeBSD::Jail.create(name) do
        path "/"
        cpus 1023
      end
    end
    FreeBSD::Jail.find(name).should be_nil
  end
end
