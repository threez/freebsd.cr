require "./spec_helper"
require "file_utils"

private def with_inotify_dir(&)
  pending!("needs FreeBSD 15 inotify(2)") unless INOTIFY_AVAILABLE
  dir = File.tempname("crin")
  Dir.mkdir_p(dir)
  inotify = IN.new
  begin
    yield inotify, dir
  ensure
    inotify.close
    FileUtils.rm_rf(dir)
  end
end

describe FreeBSD::Inotify do
  it "reports entries created, modified, renamed and deleted in a directory" do
    with_inotify_dir do |inotify, dir|
      wd = inotify.watch(dir, IN::Mask::Create | IN::Mask::Modify | IN::Mask::Move | IN::Mask::Delete)
      inotify.watch_path(wd).should eq(dir)

      path = File.join(dir, "a.txt")
      File.write(path, "hello")
      File.rename(path, File.join(dir, "b.txt"))
      File.delete(File.join(dir, "b.txt"))

      seen = [] of IN::Event
      until seen.any?(&.mask.delete?)
        events = inotify.wait(5.seconds)
        events.should_not be_empty
        seen.concat(events)
      end
      seen.map(&.wd).uniq!.should eq([wd])
      seen.first.mask.should eq(IN::Mask::Create)
      seen.first.name.should eq("a.txt")
      seen.first.path.should eq(path)
      seen.any?(&.mask.modify?).should be_true
      from = seen.find!(&.mask.moved_from?)
      to = seen.find!(&.mask.moved_to?)
      from.name.should eq("a.txt")
      to.name.should eq("b.txt")
      from.cookie.should eq(to.cookie)
      # The pairing cookie is 0 on UFS (15.2) and set on ZFS; see the README.
      seen.last.name.should eq("b.txt")
    end
  end

  it "watches a single file and reports its removal with Ignored" do
    with_inotify_dir do |inotify, dir|
      path = File.join(dir, "f")
      File.write(path, "x")
      wd = inotify.watch(path, IN::Mask::Modify | IN::Mask::DeleteSelf | IN::Mask::Attrib)
      File.open(path, "a", &.print("y"))
      event = in_wait_for(inotify, &.mask.modify?).should_not be_nil
      event.name.should be_nil
      event.path.should eq(path)
      File.delete(path)
      in_wait_for(inotify, &.mask.delete_self?).should_not be_nil
      in_wait_for(inotify, &.ignored?).should_not be_nil
      inotify.watch_path(wd).should be_nil
    end
  end

  it "flags directories, and supports OnlyDir, MaskCreate and OneShot" do
    with_inotify_dir do |inotify, dir|
      inotify.watch(dir, IN::Mask::Create)
      Dir.mkdir(File.join(dir, "sub"))
      event = in_wait_for(inotify, &.mask.create?).should_not be_nil
      event.dir?.should be_true
      event.name.should eq("sub")

      File.write(File.join(dir, "file"), "")
      expect_raises(IN::NotDirectoryError) { inotify.watch(File.join(dir, "file"), IN::Mask::Modify | IN::Mask::OnlyDir) }
      expect_raises(IN::AlreadyWatchedError) { inotify.watch(dir, IN::Mask::Create | IN::Mask::MaskCreate) }
      expect_raises(IN::NotFoundError) { inotify.watch(File.join(dir, "missing")) }

      once = inotify.watch(File.join(dir, "sub"), IN::Mask::Create | IN::Mask::OneShot)
      File.write(File.join(dir, "sub", "1"), "")
      in_wait_for(inotify) { |e| e.wd == once && e.mask.create? }.should_not be_nil
      in_wait_for(inotify) { |e| e.wd == once && e.ignored? }.should_not be_nil
    end
  end

  it "watches relative to a directory descriptor" do
    with_inotify_dir do |inotify, dir|
      Dir.mkdir(File.join(dir, "sub"))
      fd = LibC.open(dir, LibC::O_RDONLY | LibOpenat::O_DIRECTORY)
      begin
        wd = inotify.watch(fd, "sub", IN::Mask::Create)
        sub = inotify.watch(fd, ".", IN::Mask::Delete)
        inotify.watch_path(wd).should eq("sub")
        File.write(File.join(dir, "sub", "x"), "")
        event = in_wait_for(inotify, &.mask.create?).should_not be_nil
        event.wd.should eq(wd)
        event.name.should eq("x")
        File.delete(File.join(dir, "sub", "x"))
        Dir.delete(File.join(dir, "sub"))
        in_wait_for(inotify) { |e| e.wd == sub && e.mask.delete? }.should_not be_nil
        expect_raises(IN::NotFoundError) { inotify.watch(fd, "nope") }
      ensure
        LibC.close(fd)
      end
    end
  end

  it "removes watches" do
    with_inotify_dir do |inotify, dir|
      wd = inotify.watch(dir, IN::Mask::Create)
      inotify.unwatch(wd)
      in_wait_for(inotify) { |e| e.wd == wd && e.ignored? }.should_not be_nil
      expect_raises(IN::InvalidError) { inotify.unwatch(wd) }
      expect_raises(IN::InvalidError) { inotify.unwatch(4711) }
    end
  end

  it "keeps other fibers running while waiting, and wakes at the timeout" do
    with_inotify_dir do |inotify, dir|
      inotify.watch(dir, IN::Mask::Create)
      inotify.wait(30.milliseconds).should be_empty

      ticks = 0
      done = false
      spawn do
        until done
          sleep 10.milliseconds
          ticks += 1
        end
      end
      spawn do
        sleep 150.milliseconds
        File.write(File.join(dir, "late"), "")
      end
      events = inotify.wait(5.seconds)
      done = true
      events.map(&.name).should eq(["late"])
      ticks.should be > 3
    end
  end

  it "returns empty from a waiter when closed, and raises afterwards" do
    with_inotify_dir do |inotify, dir|
      inotify.watch(dir)
      spawn do
        sleep 30.milliseconds
        inotify.close
      end
      inotify.wait.should be_empty
      inotify.closed?.should be_true
      expect_raises(IN::ClosedError) { inotify.watch(dir) }
      inotify.close # idempotent
    end
  end
end

describe "FreeBSD::Inotify path hardening (SYS-8)" do
  it "refuses a path with a NUL byte" do
    with_inotify_dir do |inotify, dir|
      expect_raises(IN::InvalidError) { inotify.watch("#{dir}\0/etc") }
      expect_raises(IN::InvalidError) { inotify.watch(0, "x\0y") }
      inotify.watch(dir).should be > 0
    end
  end
end
