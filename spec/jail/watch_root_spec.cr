require "./spec_helper"

describe FreeBSD::Jail::Watcher do
  it "reports parameter changes, attaches, child jails and removal by jid" do
    pending!("requires root") unless JAIL_ROOT
    with_test_jail("watch", {"children.max" => "2"}) do |jail|
      watcher = jail.watch
      begin
        watcher.wait(10.milliseconds).should be_nil

        jail.update("host.hostname": "watched.test")
        note = watcher.wait(5.seconds).should_not be_nil
        note.events.should eq(FreeBSD::Jail::Event::Set)

        status = jail.run("/usr/bin/true")
        status.success?.should be_true
        note = watcher.wait(5.seconds).should_not be_nil
        note.events.attach?.should be_true
        note.attached_pid.should_not be_nil

        child = FreeBSD::Jail.create(name: "#{jail.name}.kid", path: "/")
        note = watcher.wait(5.seconds).should_not be_nil
        note.events.child?.should be_true
        note.child_jid.should eq(child.jid)
        child.remove
        watcher.wait(10.milliseconds) # the child's removal sets nothing here

        jail.remove
        note = watcher.wait(5.seconds).should_not be_nil
        note.removed?.should be_true
      ensure
        watcher.close
      end
    end
  end

  it "only reports the requested events, but always the removal" do
    pending!("requires root") unless JAIL_ROOT
    with_test_jail("watchsel") do |jail|
      watcher = FreeBSD::Jail.watch(jail.jid, :attach)
      begin
        jail.update("host.hostname": "ignored.test")
        watcher.wait(50.milliseconds).should be_nil
        jail.remove
        note = watcher.wait(5.seconds).should_not be_nil
        note.events.should eq(FreeBSD::Jail::Event::Remove)
      ensure
        watcher.close
      end
    end
  end

  it "watches through a jail descriptor until the jail is removed" do
    pending!("requires root") unless JAIL_ROOT
    with_test_jail("watchdesc") do |jail|
      handle = FreeBSD::Jail.open(jail.jid) || fail "cannot open a descriptor for #{jail.jid}"
      watcher = handle.watch
      seen = [] of FreeBSD::Jail::Event
      begin
        handle.update("host.hostname": "desc.test")
        FreeBSD::Jail.remove(jail.jid) # by jid: the descriptor stays open
        while note = watcher.wait(5.seconds)
          seen << note.events
          break if note.removed?
        end
      ensure
        watcher.close
        handle.close
      end
      seen.any?(&.set?).should be_true
      seen.last.remove?.should be_true
    end
  end

  it "raises NotFoundError for an unknown jid" do
    pending!("requires root") unless JAIL_ROOT
    expect_raises(FreeBSD::Jail::NotFoundError) { FreeBSD::Jail.watch(999_999) }
  end
end
