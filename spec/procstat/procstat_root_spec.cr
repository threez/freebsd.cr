require "./spec_helper"
require "../../src/freebsd/jail/all"

private alias PS = FreeBSD::Procstat

# Waits for a process matching the block to show up.
private def wait_for_process(& : PS::Process -> Bool) : PS::Process?
  100.times do
    if found = PS.processes.find { |process| yield process }
      return found
    end
    sleep 0.05.seconds
  end
  nil
end

# Root-only (CI): other users' processes and jails.
describe "FreeBSD::Procstat (root)" do
  it "reads init's details" do
    pending!("requires root") unless PROCSTAT_ROOT
    init = PS.process(1)
    init.command.should eq("init")
    init.uid.should eq(0)
    init.ppid.should eq(0)
    init.jailed?.should be_false
    init.arguments.first.should match(/init\z/)
    init.executable.should eq("/sbin/init")
    init.files.find(&.usage.root_directory?).try(&.path).should eq("/")
    init.memory_map.any? { |entry| entry.path == "/sbin/init" }.should be_true
    init.limits[PS::Limit::OpenFiles].should_not be_nil
  end

  it "reads another user's process" do
    pending!("requires root") unless PROCSTAT_ROOT
    su = Process.new("/usr/bin/su", ["-m", "nobody", "-c", "exec /bin/sleep 61"], env: {"CRPROCSTAT_NOBODY" => "1"})
    begin
      sleeper = wait_for_process { |process| process.command == "sleep" && process.arguments == ["/bin/sleep", "61"] }.not_nil!
      nobody = System::User.find_by(name: "nobody").id.to_u32
      sleeper.uid.should eq(nobody)
      sleeper.ruid.should eq(nobody)
      PS.processes(user: "nobody").map(&.pid).should contain(sleeper.pid)
      PS.processes(user: 0).map(&.pid).should_not contain(sleeper.pid)
      sleeper.environment["CRPROCSTAT_NOBODY"]?.should eq("1")
      sleeper.files.find(&.usage.text?).try(&.path).should eq("/bin/sleep")
      sleeper.threads.size.should eq(1)
      Process.signal(Signal::TERM, sleeper.pid)
    ensure
      su.wait rescue nil
    end
  end

  it "lists a jail's processes" do
    pending!("requires root") unless PROCSTAT_ROOT
    jail = FreeBSD::Jail.create("crprocstat#{Process.pid}") do
      path "/"
      persist
    end
    sleeper = Process.new("/usr/sbin/jexec", [jail.jid.to_s, "/bin/sleep", "62"])
    begin
      found = wait_for_process { |process| process.jid == jail.jid && process.command == "sleep" }.not_nil!
      found.jailed?.should be_true
      found.arguments.should eq(["/bin/sleep", "62"])
      jail.processes.map(&.pid).should eq([found.pid])
      PS.processes(jail: jail).map(&.pid).should eq([found.pid])
      PS.processes(jail: jail.jid.to_s).map(&.pid).should eq([found.pid])
      PS.processes(jail: 0).map(&.pid).should contain(Process.pid)
      found.files.find(&.usage.jail_directory?).try(&.path).should eq("/")
    ensure
      sleeper.terminate rescue nil
      sleeper.wait rescue nil
      jail.remove
    end
  end

  it "pairs with rctl usage" do
    pending!("requires root") unless PROCSTAT_ROOT
    pending!("kern.racct.enable is 0") unless FreeBSD::Rctl.enabled?
    me = PS.current
    me.rctl.should eq(FreeBSD::Rctl.process(Process.pid))
    usage = me.rctl.usage
    usage[FreeBSD::Rctl::Resource::Openfiles].should be > 0
    usage[FreeBSD::Rctl::Resource::Nthr].should eq(me.thread_count)
  end
end
