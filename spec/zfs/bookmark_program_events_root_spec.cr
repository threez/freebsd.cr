require "./spec_helper"

# Root-only (CI): bookmarks, channel programs and the event log.
describe "FreeBSD::ZFS bookmarks (root)" do
  it "creates, lists, sends from and destroys bookmarks" do
    pending!("requires root") unless ZFS_ROOT
    with_test_fs("mark") do |fs|
      a = fs.snapshot("a")
      mark = a.bookmark("a")
      mark.name.should eq("#{fs.name}#a")
      mark.dataset_name.should eq(fs.name)
      mark.short_name.should eq("a")
      mark.guid.should eq(a.guid)
      mark.createtxg.should eq(a.createtxg)
      mark.created_at.should eq(a.created_at)
      zget("guid", mark.name).should eq(a.guid.to_s)

      copy = FreeBSD::ZFS.bookmark("#{fs.name}#copy", mark.name)
      copy.guid.should eq(a.guid)
      fs.bookmarks.map(&.short_name).sort!.should eq(["a", "copy"])

      a.destroy
      b = fs.snapshot("b")
      File.tempfile("crzfs-incr") do |file|
        b.send(file, from: "#a")
        file.size.should be > 0
      end

      expect_raises(FreeBSD::ZFS::ExistsError) { b.bookmark("a") }
      expect_raises(FreeBSD::ZFS::InvalidError) { FreeBSD::ZFS.bookmark({"#{fs.name}@x" => b.name}) }
      expect_raises(FreeBSD::ZFS::NotFoundError) { FreeBSD::ZFS.bookmark!("#{fs.name}#nope") }

      mark.destroy
      FreeBSD::ZFS.destroy_bookmarks([copy.name])
      fs.bookmarks.should be_empty
    end
  end
end

describe "FreeBSD::ZFS.program (root)" do
  it "runs a channel program with arguments and returns its result" do
    pending!("requires root") unless ZFS_ROOT
    with_test_fs("prog") do |fs|
      fs.snapshot("one")
      fs.snapshot("two")
      result = FreeBSD::ZFS.program(ZFS_TEST_POOL, <<-LUA, [fs.name])
        args = ...
        snaps = {}
        for snap in zfs.list.snapshots(args["argv"][1]) do
          snaps[#snaps + 1] = snap
        end
        return {count = #snaps, names = snaps, ok = true}
        LUA
      result = result.as(Hash(String, FreeBSD::ZFS::NvValue))
      result["count"].should eq(2)
      result["ok"].should be_true
      # A Lua table comes back as a hash keyed by index; zfs.list order is
      # not creation order.
      names = result["names"].as(Hash(String, FreeBSD::ZFS::NvValue))
      names.keys.sort!.should eq(["1", "2"])
      names.map { |_, name| name.as(String) }.sort!.should eq(["#{fs.name}@one", "#{fs.name}@two"])
    end
  end

  it "changes the pool atomically and runs read-only with sync: false" do
    pending!("requires root") unless ZFS_ROOT
    with_test_fs("progw") do |fs|
      FreeBSD::ZFS.program(ZFS_TEST_POOL, <<-LUA, [fs.name]).should be_nil
        args = ...
        assert(zfs.sync.snapshot(args["argv"][1] .. "@lua") == 0)
        LUA
      fs.snapshot?("lua").should_not be_nil

      FreeBSD::ZFS.program(ZFS_TEST_POOL, %(local value = zfs.get_prop("#{fs.name}", "type") return value), sync: false).should eq("filesystem")
      expect_raises(FreeBSD::ZFS::ProgramError) do
        FreeBSD::ZFS.program(ZFS_TEST_POOL, %(zfs.sync.snapshot("#{fs.name}@nosync")), sync: false)
      end
    end
  end

  it "raises ProgramError for Lua errors and exceeded limits" do
    pending!("requires root") unless ZFS_ROOT
    error = expect_raises(FreeBSD::ZFS::ProgramError) { FreeBSD::ZFS.program(ZFS_TEST_POOL, %(error("boom"))) }
    error.message.to_s.should contain("boom")

    error = expect_raises(FreeBSD::ZFS::ProgramError) do
      FreeBSD::ZFS.program(ZFS_TEST_POOL, "while true do end", instruction_limit: 1000)
    end
    error.errno.should eq(Errno::ETIMEDOUT)
  end
end

describe "FreeBSD::ZFS.events (root)" do
  it "reads pool events and follows new ones" do
    pending!("requires root") unless ZFS_ROOT
    FreeBSD::ZFS.events do |events|
      all = events.to_a
      all.should_not be_empty
      all.map(&.eid).should eq(all.map(&.eid).sort!)
      all.any? { |event| event.pool == ZFS_TEST_POOL }.should be_true
      events.next?.should be_nil
    end

    FreeBSD::ZFS.events(from_end: true) do |events|
      events.next?.should be_nil
      with_test_fs("events") do |fs|
        fs.snapshot("ev")
        event = events.next(5.seconds).should_not be_nil
        event.event_class.should start_with("sysevent.fs.zfs.")
        event.time.should be_close(Time.utc, 1.minute)
        event.eid.should be > 0
      end
    end
  end
end
