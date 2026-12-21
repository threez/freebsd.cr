require "./spec_helper"

private alias JS = FreeBSD::Jail

describe "FreeBSD::Jail::Spec#mount paths (JAIL-10)" do
  it "refuses .. and NUL in a mount destination" do
    spec = JS::Spec.new("sec")
    spec.path("/jails/sec")
    ["/../../etc", "/a/../../etc", "..", "/x/..", "", "/a\0b"].each do |at|
      expect_raises(ArgumentError, /mount (path|point)/) { spec.mount("/srv/data", at: at) }
      expect_raises(ArgumentError, /mount (path|point)/) { spec.mount_tmpfs(at) }
    end
    spec.mounts.should be_empty
  end

  it "still accepts ordinary destinations" do
    spec = JS::Spec.new("sec")
    spec.path("/jails/sec")
    spec.mount("/srv/data", at: "/var/db")
    spec.mount_tmpfs("/tmp")
    spec.mount_devfs
    spec.mount("/usr/src", read_only: true)
    spec.host_mounts.map(&.path).should eq(["/jails/sec/var/db", "/jails/sec/tmp", "/jails/sec/dev", "/jails/sec/usr/src"])
  end

  it "catches a path added behind its back when the host paths are built" do
    spec = JS::Spec.new("sec")
    spec.path("/jails/sec")
    spec.mounts << FreeBSD::Mount::Spec.nullfs("/srv", "/../../etc")
    expect_raises(ArgumentError, /mount (path|point)/) { spec.host_mounts }
  end

  it "takes a before_mount guard" do
    spec = JS::Spec.new("sec")
    spec.before_mount { |_path| }.should be(spec)
  end
end

{% if flag?(:freebsd) %}
  # Forks, puts a pipe's write end on descriptor 9 (inheritable), optionally
  # marks inherited descriptors close-on-exec, and execs a shell that writes
  # to descriptor 9. Returns the shell's exit status.
  private def fork_exec_sh(mark : Bool) : Int32
    fds = uninitialized Int32[2]
    LibC.pipe(fds.to_unsafe).should eq(0)
    argv = Pointer(Pointer(UInt8)).malloc(4)
    argv[0] = "sh".to_unsafe
    argv[1] = "-c".to_unsafe
    argv[2] = "exec 2>/dev/null; echo x >&9".to_unsafe
    argv[3] = Pointer(UInt8).null
    pid = LibC.fork
    if pid == 0
      LibC.dup2(fds[1], 9)
      FreeBSD::Jail::Launcher.cloexec_inherited if mark
      LibC.execvp("/bin/sh", argv)
      LibC._exit(127)
    end
    begin
      LibC.waitpid(pid, out status, 0)
      status >> 8
    ensure
      LibC.close(fds[0])
      LibC.close(fds[1])
    end
  end

  describe "FreeBSD::Jail::Launcher (JAIL-5)" do
    it "marks descriptors without close-on-exec as close-on-exec and leaves the standard streams alone" do
      reads = uninitialized Int32[2]
      LibC.pipe(reads.to_unsafe).should eq(0)
      inherited = reads[0]
      begin
        # The descriptor is inheritable, as one from a C library would be.
        LibC.fcntl(inherited, LibC::F_GETFD).should eq(0)
        pid = LibC.fork
        if pid == 0
          FreeBSD::Jail::Launcher.cloexec_inherited
          flag_ok = (LibC.fcntl(inherited, LibC::F_GETFD) & LibC::FD_CLOEXEC) != 0
          std_ok = (0..2).all? { |fd| (LibC.fcntl(fd, LibC::F_GETFD) & LibC::FD_CLOEXEC) == 0 }
          LibC._exit(flag_ok && std_ok ? 0 : 1)
        end
        LibC.waitpid(pid, out wait_status, 0)
        (wait_status >> 8).should eq(0)
        # The parent's descriptor is untouched.
        LibC.fcntl(inherited, LibC::F_GETFD).should eq(0)
      ensure
        LibC.close(reads[0])
        LibC.close(reads[1])
      end
    end

    it "does not leak a descriptor into a program exec'd afterwards" do
      # The shell writes to descriptor 9: it works only if 9 was inherited.
      leaked = fork_exec_sh(mark: false)
      leaked.should eq(0) # control: without the marking the descriptor is inherited
      fork_exec_sh(mark: true).should_not eq(0)
    end
  end
{% end %}

describe "FreeBSD::Jail::Throttle lock (JAIL-12)" do
  it "holds an exclusive lock while the block runs and releases it afterwards" do
    path = File.join(Dir.tempdir, "throttle-lock-spec-#{Process.pid}-#{Random::Secure.hex(3)}")
    begin
      ran = false
      FreeBSD::Jail::Throttle.locked(path) do
        ran = true
        other = File.open(path, "r")
        begin
          # A second process (here: a second open file description) cannot take it.
          expect_raises(IO::Error) { other.flock_exclusive(blocking: false) { } }
        ensure
          other.close
        end
      end
      ran.should be_true
      File.open(path, "r") { |file| file.flock_exclusive(blocking: false) { } }
      (File.info(path).permissions.value & 0o777).should eq(0o600)
    ensure
      File.delete?(path)
    end
  end

  it "does not follow a symlink for the lock file" do
    path = File.join(Dir.tempdir, "throttle-lock-link-#{Process.pid}-#{Random::Secure.hex(3)}")
    target = "#{path}-target"
    File.write(target, "keep")
    File.symlink(target, path)
    begin
      expect_raises(FreeBSD::Jail::ThrottleError, /cannot open/) { FreeBSD::Jail::Throttle.locked(path) { } }
      File.read(target).should eq("keep")
    ensure
      File.delete?(path)
      File.delete?(target)
    end
  end

  it "releases the lock when the block raises" do
    path = File.join(Dir.tempdir, "throttle-lock-raise-#{Process.pid}-#{Random::Secure.hex(3)}")
    begin
      expect_raises(Exception, "boom") { FreeBSD::Jail::Throttle.locked(path) { raise "boom" } }
      File.open(path, "r") { |file| file.flock_exclusive(blocking: false) { } }
    ensure
      File.delete?(path)
    end
  end
end

private def jail_capture(jail, command, args, **options) : String
  stdout = IO::Memory.new
  stderr = IO::Memory.new
  streams = options.merge(output: stdout, error: stderr)
  status = jail.run(command, args, **streams)
  fail "#{command} #{args.join(' ')} exited #{status.inspect}: #{stderr.to_s.strip} #{stdout.to_s.strip}" unless status.success?
  stdout.to_s
end

describe "FreeBSD::Jail::Handle#spawn session and groups (JAIL-6, root)" do
  it "runs the command as its own session leader unless told otherwise" do
    pending!("requires root") unless JAIL_ROOT
    with_test_jail("sess") do |jail|
      pid, sid = jail_capture(jail, "/bin/sh", ["-c", "ps -o pid= -o sid= -p $$"]).split
      pid.should eq(sid)
      pid, sid = jail_capture(jail, "/bin/sh", ["-c", "ps -o pid= -o sid= -p $$"], new_session: false).split
      pid.should_not eq(sid)
    end
  end

  it "replaces the supplementary groups on request" do
    pending!("requires root") unless JAIL_ROOT
    with_test_jail("groups") do |jail|
      groups = jail_capture(jail, "/usr/bin/id", ["-G"], groups: [65533_u32]).strip.split
      groups.should contain("65533")
      groups.size.should be <= 2 # the primary group and the requested one
    end
  end
end
