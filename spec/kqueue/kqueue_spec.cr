require "./spec_helper"
require "file_utils"

private def on_freebsd(&)
  {% if flag?(:freebsd) %}
    yield
  {% else %}
    pending!("FreeBSD only")
  {% end %}
end

describe FreeBSD::Kqueue do
  it "reports a process exit with its status, and keeps other fibers running" do
    on_freebsd do
      kq = K.new
      begin
        child = Process.new("/bin/sh", ["-c", "sleep 0.3; exit 3"])
        kq.watch_process(child.pid, tag: 7)
        ticks = 0
        done = false
        spawn do
          until done
            sleep 10.milliseconds
            ticks += 1
          end
        end
        event = kq_wait_for(kq, &.exited?).should_not be_nil
        done = true
        event.pid.should eq(child.pid)
        event.tag.should eq(7)
        event.exit_status.not_nil!.exit_code.should eq(3)
        ticks.should be > 3 # the fiber ran while we waited in the kqueue
        child.wait
      ensure
        kq.close
      end
    end
  end

  it "reports fork and exec, and follows children with track" do
    on_freebsd do
      kq = K.new
      begin
        events = K::ProcEvent::Exit | K::ProcEvent::Fork | K::ProcEvent::Exec
        child = Process.new("/bin/sh", ["-c", "sleep 0.2; /bin/sh -c 'exec /usr/bin/true'; sleep 0.1; true"])
        kq.watch_process(child.pid, events, track: true)
        seen = K::ProcEvent::None
        children = [] of Int32
        kq_wait_for(kq) do |e|
          seen |= e.proc_events
          children << e.pid if e.proc_events.child?
          e.exited? && e.pid == child.pid
        end.should_not be_nil
        seen.fork?.should be_true
        seen.child?.should be_true
        seen.exec?.should be_true
        children.should_not be_empty
        children.should_not contain(child.pid)
        child.wait
      ensure
        kq.close
      end
    end
  end

  it "watches an unrelated process" do
    on_freebsd do
      kq = K.new
      begin
        child = Process.new("/bin/sleep", ["0.1"])
        kq.watch_process(child.pid)
        kq_wait_for(kq, &.exited?).should_not be_nil
        child.wait
        expect_raises(K::NotFoundError) { kq.watch_process(child.pid) }
      ensure
        kq.close
      end
    end
  end

  it "counts signals and can swallow them" do
    on_freebsd do
      kq = K.new
      begin
        kq.watch_signal(::Signal::USR1, ignore: true, tag: 1)
        Process.signal(::Signal::USR1, Process.pid)
        Process.signal(::Signal::USR1, Process.pid)
        event = kq_wait_for(kq) { |e| e.signal == ::Signal::USR1 }.should_not be_nil
        event.count.should be >= 1
        event.tag.should eq(1)
      ensure
        kq.close
        ::Signal::USR1.reset
      end
    end
  end

  it "reports vnode changes of an open file and of a path it owns" do
    on_freebsd do
      dir = File.tempname("crkq")
      Dir.mkdir_p(dir)
      kq = K.new
      begin
        path = File.join(dir, "watched")
        File.write(path, "one")
        ident = kq.watch_vnode(path)
        File.open(path, "a", &.print("two"))
        event = kq_wait_for(kq, &.filter.vnode?).should_not be_nil
        event.ident.should eq(ident)
        event.vnode_events.write?.should be_true

        # A directory reports entries coming and going.
        dident = kq.watch_vnode(dir, K::VnodeEvent::Write)
        File.write(File.join(dir, "new"), "x")
        kq_wait_for(kq) { |e| e.ident == dident }.should_not be_nil

        File.delete(path)
        kq_wait_for(kq) { |e| e.ident == ident && e.vnode_events.delete? }.should_not be_nil

        kq.unwatch(K::Filter::Vnode, dident)
        expect_raises(K::NotFoundError) { kq.unwatch(K::Filter::Vnode, dident) }

        expect_raises(K::NotFoundError) { kq.watch_vnode(File.join(dir, "missing")) }

        # A caller-owned descriptor.
        File.open(File.join(dir, "new")) do |file|
          kq.watch_vnode(file, K::VnodeEvent::Attrib)
          File.chmod(file.path, 0o600)
          kq_wait_for(kq) { |e| e.ident == file.fd && e.vnode_events.attrib? }.should_not be_nil
        end
      ensure
        kq.close
        FileUtils.rm_rf(dir)
      end
    end
  end

  it "fires periodic and one-shot timers" do
    on_freebsd do
      kq = K.new
      begin
        kq.timer(1, 20.milliseconds, tag: 5)
        kq.timer(2, 30.milliseconds, one_shot: true)
        ones = 0
        ticks = 0
        kq_wait_for(kq) do |e|
          ticks += e.count.to_i if e.ident == 1
          ones += 1 if e.ident == 2
          ticks >= 5
        end.should_not be_nil
        ones.should eq(1)

        kq.unwatch(K::Filter::Timer, 1)
        expect_raises(K::InvalidError) { kq.timer(3, 0.seconds) }
      ensure
        kq.close
      end
    end
  end

  it "wakes a waiter with a user event from another fiber" do
    on_freebsd do
      kq = K.new
      begin
        kq.user(9, tag: 3)
        spawn do
          sleep 30.milliseconds
          kq.trigger(9)
        end
        started = K.now
        events = kq.wait(5.seconds)
        (K.now - started).should be < 2.seconds
        events.size.should eq(1)
        events[0].filter.user?.should be_true
        events[0].tag.should eq(3)
      ensure
        kq.close
      end
    end
  end

  it "returns nothing at a timeout, and when closed meanwhile" do
    on_freebsd do
      kq = K.new
      begin
        started = K.now
        kq.wait(50.milliseconds).should be_empty
        (K.now - started).should be >= 40.milliseconds
        kq.next_event(10.milliseconds).should be_nil

        spawn do
          sleep 30.milliseconds
          kq.close
        end
        kq.wait.should be_empty
        kq.closed?.should be_true
        expect_raises(K::ClosedError) { kq.timer(1, 1.second) }
        kq.close # idempotent
      ensure
        kq.close
      end
    end
  end

  it "raises NotFoundError for a missing jail" do
    on_freebsd do
      kq = K.new
      begin
        expect_raises(K::NotFoundError) { kq.watch_jail(999_999) }
      ensure
        kq.close
      end
    end
  end
end

describe "FreeBSD::Kqueue#watch_vnode(path) hardening (SYS-8, SYS-9)" do
  it "does not block on a planted FIFO and refuses special files" do
    on_freebsd do
      dir = File.tempname("crkq_fifo")
      Dir.mkdir_p(dir)
      kq = K.new
      begin
        fifo = File.join(dir, "fifo")
        LibC.mkfifo(fifo, 0o600).should eq(0)
        expect_raises(K::InvalidError, /not a regular file/) { kq.watch_vnode(fifo) }
        file = File.join(dir, "plain")
        File.write(file, "x")
        kq.watch_vnode(file).should be > 0
        kq.watch_vnode(dir).should be > 0
      ensure
        kq.close
        FileUtils.rm_rf(dir)
      end
    end
  end

  it "does not follow a symlink by default, only with follow: true, and refuses NUL" do
    on_freebsd do
      dir = File.tempname("crkq_link")
      Dir.mkdir_p(dir)
      kq = K.new
      begin
        File.write(File.join(dir, "t"), "x")
        File.symlink(File.join(dir, "t"), File.join(dir, "l"))
        expect_raises(K::Error) { kq.watch_vnode(File.join(dir, "l")) }
        expect_raises(K::Error) { kq.watch_vnode(File.join(dir, "l"), follow: false) }
        kq.watch_vnode(File.join(dir, "l"), follow: true).should be > 0
        expect_raises(K::InvalidError) { kq.watch_vnode("#{dir}/t\0x") }
      ensure
        kq.close
        FileUtils.rm_rf(dir)
      end
    end
  end
end
