require "./spec_helper"
require "socket"

private alias PS = FreeBSD::Procstat

lib LibCrProcstatSpec
  fun getgid : UInt32
end

describe FreeBSD::Procstat do
  it "describes the current process" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    me = PS.current
    me.pid.should eq(Process.pid)
    me.ppid.should eq(Process.ppid)
    me.uid.should eq(LibC.getuid)
    me.gid.should eq(LibCrProcstatSpec.getgid)
    me.state.running?.should be_true
    me.zombie?.should be_false
    me.system?.should be_false
    me.emulation.should eq("FreeBSD ELF64")
    me.thread_count.should be >= 1
    me.virtual_size.should be > me.resident_size
    me.resident_size.should be > 0
    me.started_at.should be_close(Time.utc, 1.hour)
    me.rusage.user_time.should be >= Time::Span.zero
    me.rusage.cpu_time.should eq(me.rusage.user_time + me.rusage.system_time)
    # nil when the binary was replaced meanwhile (parallel spec runs share
    # ~/.cache/crystal/crystal-run-spec.tmp).
    if binary = me.executable
      File.basename(binary).should start_with(me.command) # comm is cut at 19
      me.arguments.first.should eq(binary)
    end
    File.basename(me.arguments.first).should start_with(me.command)
    me.environment.has_key?("PATH").should be_true # as at exec time
    me.cwd.should eq(File.realpath(Dir.current))
    me.umask.should be <= 0o777
    me.osrel.should be > 1_400_000
    me.all_groups.should contain(LibCrProcstatSpec.getgid)
    me.inspect.should contain("pid=#{Process.pid}")
    me.to_s.should eq("#{Process.pid} #{me.command}")
    me.should eq(me.reload)
    me.alive?.should be_true
  end

  it "lists processes and threads" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    all = PS.processes
    all.map(&.pid).should contain(Process.pid)
    all.map(&.pid).uniq!.size.should eq(all.size) # one entry per process
    mine = PS.processes(user: LibC.getuid)
    mine.should_not be_empty
    mine.all?(&.uid.==(LibC.getuid)).should be_true
    name = System::User.find_by(id: LibC.getuid.to_s).username
    PS.processes(user: name).map(&.pid).should contain(Process.pid)
    expect_raises(PS::NotFoundError) { PS.processes(user: "no_such_user_crps") }
    PS.processes(jail: PS.current.jid).map(&.pid).should contain(Process.pid)
    expect_raises(ArgumentError, /jid/) { PS.processes(jail: "web") }
    threads = PS.current.threads
    threads.size.should eq(PS.current.thread_count)
    threads.first.tid.should be > 100_000
    threads.first.name.should_not be_empty
  end

  it "reads a child's command line, environment and state" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    with_sleeper do |child|
      sleeper = PS.process(child.pid)
      50.times do
        break if sleeper.wait_message == "nanslp"
        sleep 0.02.seconds
        sleeper = sleeper.reload
      end
      sleeper.command.should eq("sleep")
      sleeper.ppid.should eq(Process.pid)
      sleeper.arguments.should eq(["/bin/sleep", "60"])
      # Another process's environment and memory map need debug rights
      # (root, or security.bsd.unprivileged_proc_debug=1).
      begin
        sleeper.environment["CRPROCSTAT"].should eq("yes")
        sleeper.memory_map.any? { |entry| entry.path == "/bin/sleep" }.should be_true
      rescue PS::PermissionError
        PROCSTAT_ROOT.should be_false
      end
      sleeper.state.sleeping?.should be_true
      sleeper.wait_message.should eq("nanslp")
      sleeper.executable.should eq("/bin/sleep")
      PS.children(Process.pid).map(&.pid).should contain(child.pid)
    end
    PS.process?(999_999).should be_nil
    expect_raises(PS::NotFoundError, /999999/) { PS.process(999_999) }
  end

  it "lists open files with sockets, pipes and rights" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    server = TCPServer.new("127.0.0.1", 0)
    reader, writer = IO.pipe
    path = File.tempname("crprocstat")
    file = File.open(path, "w")
    file.print("hello")
    file.flush
    begin
      files = PS.current.files
      socket = files.find! { |entry| entry.fd == server.fd }
      socket.type.socket?.should be_true
      info = socket.socket.not_nil!
      info.inet?.should be_true
      info.stream?.should be_true
      info.tcp?.should be_true
      info.udp?.should be_false
      info.domain_name.should eq("internet")
      info.local_address.should eq(server.local_address)
      info.peer_address.should be_nil

      pipe = files.find! { |entry| entry.fd == reader.fd }
      pipe.type.pipe?.should be_true
      pipe.readable?.should be_true

      opened = files.find! { |entry| entry.fd == file.fd }
      opened.type.vnode?.should be_true
      # The kernel's path lookup is best-effort (name cache); nil on a miss.
      [nil, File.realpath(path)].should contain(opened.path)
      opened.writable?.should be_true
      opened.offset.should eq(5)
      opened.vnode.try(&.type.regular?).should be_true
      opened.vnode.try(&.size).should eq(5)
      opened.rights.not_nil!.includes?(:write).should be_true
      opened.rights.not_nil!.to_a.should contain(FreeBSD::Capsicum::Capability::Right::Write)
      opened.label.should eq(file.fd.to_s)

      cwd = files.find!(&.usage.working_directory?)
      cwd.descriptor?.should be_false
      cwd.label.should eq("cwd")
      cwd.rights.should be_nil
      files.find(&.usage.text?).try(&.path).should eq(PS.current.executable)

      PS.current.files(mmapped: true).count(&.usage.mmap?).should be > 0
    ensure
      file.close
      File.delete(path)
      reader.close
      writer.close
      server.close
    end
  end

  it "reads a limited descriptor's rights" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    path = File.tempname("crprocstat")
    File.write(path, "x")
    file = File.open(path)
    begin
      FreeBSD::Capsicum::Capability::Rights.new(:read, :fstat).apply_to(file)
      rights = PS.current.files.find { |entry| entry.fd == file.fd }.try(&.rights).not_nil!
      rights.to_a.should eq([FreeBSD::Capsicum::Capability::Right::Read, FreeBSD::Capsicum::Capability::Right::Fstat])
    ensure
      file.close
      File.delete(path)
    end
  end

  it "reads the memory map" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    map = PS.current.memory_map
    map.should_not be_empty
    text = map.find! { |entry| entry.type.vnode? && entry.protection.exec? } # the program's text
    text.type.vnode?.should be_true
    text.protection.write?.should be_false
    text.size.should be > 0
    text.includes?(text.start).should be_true
    text.includes?(text.end_address).should be_false
    text.to_s.should match(/\A0x[0-9a-f]+-0x[0-9a-f]+ r-x vnode /)
    map.any?(&.protection.write?).should be_true
    map.each_cons_pair { |a, b| (a.end_address <= b.start).should be_true }
  end

  it "reads resource limits and their usage" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    me = PS.current
    limits = me.limits
    limits.size.should eq(PS::Limit.values.size)
    soft, hard = limits[PS::Limit::OpenFiles]
    soft.should_not be_nil
    (hard.nil? || hard >= soft.not_nil!).should be_true
    output = `/bin/sh -c 'ulimit -n'`.strip
    soft.to_s.should eq(output) unless output == "unlimited"
    usage = me.limit_usage
    usage[PS::Limit::OpenFiles].should be > 0
    usage[PS::Limit::OpenFiles].should eq(me.files.count(&.descriptor?))
  end

  it "reports vanished processes as not found" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    child = Process.new("/usr/bin/true")
    process = PS.process?(child.pid)
    child.wait
    if process
      process.alive?.should be_false
      expect_raises(PS::NotFoundError) { process.reload }
    end
  end
end

describe "FreeBSD::Procstat::Process detail calls (SYS-10, SYS-11)" do
  it "raises NotFoundError for a snapshot whose process is gone" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    child = Process.new("/bin/sleep", ["30"])
    snapshot = PS.process(child.pid)
    snapshot.arguments.should eq(["/bin/sleep", "30"])
    child.terminate
    child.wait
    expect_raises(PS::NotFoundError) { snapshot.arguments }
    expect_raises(PS::NotFoundError) { snapshot.environment }
  end

  it "still reads the memory map of this process" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    PS.current.memory_map.should_not be_empty
  end
end
