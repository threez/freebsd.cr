require "./spec_helper"

private alias R = FreeBSD::Procctl::Reaper

# fork + exec without Crystal's Process: its child wait goes through a
# kqueue that the pdfork'ed spec child does not have (kevent: Broken pipe,
# or a hang), and the reaper specs run in such children.
private def raw_spawn(path : String, args : Array(String)) : Int32
  argv = Pointer(Pointer(UInt8)).malloc(args.size + 2)
  argv[0] = path.to_unsafe
  args.each_with_index { |arg, index| argv[index + 1] = arg.to_unsafe }
  argv[args.size + 1] = Pointer(UInt8).null
  pid = LibC.fork
  if pid == 0
    LibC.execvp(path, argv)
    LibC._exit(127)
  end
  pid.to_i32
end

private def raw_run(path : String, args : Array(String)) : Nil
  pid = raw_spawn(path, args)
  LibC.waitpid(pid, out _status, 0)
end

# Starts a shell that leaves two orphaned sleepers behind and exits.
private def spawn_orphans : Nil
  raw_run("/bin/sh", ["-c", "(sleep 300 &) ; (sleep 300 &) ; exit 0"])
end

private def wait_for(timeout : Time::Span = 3.seconds, &)
  deadline = Time.instant + timeout
  until yield
    raise "timed out" if Time.instant > deadline
    sleep 10.milliseconds
  end
end

describe "FreeBSD::Procctl::Reaper" do
  it "acquires, reports status and releases" do
    {% if flag?(:freebsd) %}
      procctl_child do
        R.reaper?.should be_false
        R.acquire
        status = R.status
        status.owned?.should be_true
        status.reaper.should eq(Process.pid)
        status.descendants.should eq(0)
        status.child_pid.should be_nil
        expect_raises(FreeBSD::Procctl::BusyError) { R.acquire }
        R.pids.should be_empty
        expect_raises(FreeBSD::Procctl::NotFoundError) { R.kill(Signal::TERM) }
        R.release
        R.reaper?.should be_false
      end
    {% else %}
      expect_raises(FreeBSD::Procctl::UnsupportedPlatformError) { R.acquire }
    {% end %}
  end

  it "adopts orphans, lists them and kills them all" do
    {% if flag?(:freebsd) %}
      procctl_child do
        R.acquire
        spawn_orphans
        wait_for { R.pids.size == 2 }
        list = R.pids
        list.all?(&.child?).should be_true
        R.status.descendants.should eq(2)
        R.status.children.should eq(2)
        result = R.kill(Signal::KILL)
        result.killed.should eq(2)
        result.failed_pid.should be_nil
        wait_for { R.reap >= 0 && R.pids.empty? }
        R.status.descendants.should eq(0)
      end
    {% else %}
      pending!("FreeBSD only")
    {% end %}
  end

  it "signals only the subtree of one child" do
    {% if flag?(:freebsd) %}
      procctl_child do
        R.acquire
        keep = raw_spawn("/bin/sleep", ["300"])
        other = raw_spawn("/bin/sleep", ["300"])
        wait_for { R.pids.size == 2 }
        R.kill(Signal::KILL, subtree: other).killed.should eq(1)
        wait_for { R.reap >= 0 && R.pids.map(&.pid) == [keep] }
        R.kill(Signal::KILL, children: true).killed.should eq(1)
        wait_for { R.reap >= 0 && R.pids.empty? }
      end
    {% else %}
      pending!("FreeBSD only")
    {% end %}
  end

  it "supervise terminates daemonized descendants on the way out" do
    {% if flag?(:freebsd) %}
      procctl_child do
        R.supervise(grace: 2.seconds) do |reaper|
          spawn_orphans
          wait_for { reaper.pids.size == 2 }
        end
        R.reaper?.should be_false # released again
        # terminate_all left nothing behind.
        # Reacquire to inspect: nothing from before is listed.
        R.acquire
        begin
          R.pids.should be_empty
        ensure
          R.release
        end
      end
    {% else %}
      pending!("FreeBSD only")
    {% end %}
  end

  it "supervise cleans up even when the block raises, and keeps an existing reaper" do
    {% if flag?(:freebsd) %}
      procctl_child do
        R.acquire
        expect_raises(Exception, "boom") do
          R.supervise(grace: 2.seconds) do |reaper|
            spawn_orphans
            wait_for { reaper.pids.size == 2 }
            raise "boom"
          end
        end
        R.reaper?.should be_true # it was a reaper before: stays one
        R.pids.should be_empty
        R.release
      end
    {% else %}
      pending!("FreeBSD only")
    {% end %}
  end

  it "terminate_all escalates to SIGKILL for processes that ignore SIGTERM" do
    {% if flag?(:freebsd) %}
      procctl_child do
        R.acquire
        raw_run("/bin/sh", ["-c", "(trap '' TERM; exec sleep 300 &) ; exit 0"])
        wait_for { R.pids.size == 1 }
        started = Time.instant
        R.terminate_all(grace: 300.milliseconds).should eq(1)
        (Time.instant - started).should be >= 300.milliseconds
        R.pids.should be_empty
        R.release
      end
    {% else %}
      pending!("FreeBSD only")
    {% end %}
  end

  it "reports the reaper of an ordinary process" do
    {% if flag?(:freebsd) %}
      status = R.status(Process.pid)
      status.owned?.should be_false
      status.reaper.should be > 0
    {% else %}
      pending!("FreeBSD only")
    {% end %}
  end
end

describe "FreeBSD::Procctl::Reaper acts only as a reaper (SYS-5)" do
  it "refuses kill, terminate_all, pids and reap when the caller is not a reaper" do
    {% if flag?(:freebsd) %}
      procctl_child do
        R.reaper?.should be_false
        expect_raises(FreeBSD::Procctl::NotReaperError) { R.kill(Signal::TERM) }
        expect_raises(FreeBSD::Procctl::NotReaperError) { R.terminate_all(grace: 10.milliseconds) }
        expect_raises(FreeBSD::Procctl::NotReaperError) { R.pids }
        expect_raises(FreeBSD::Procctl::NotReaperError) { R.pids(Process.pid) }
        expect_raises(FreeBSD::Procctl::NotReaperError) { R.reap }
        # still refused after release
        R.acquire
        R.release
        expect_raises(FreeBSD::Procctl::NotReaperError) { R.kill(Signal::KILL) }
      end
    {% else %}
      pending!("FreeBSD only")
    {% end %}
  end
end
