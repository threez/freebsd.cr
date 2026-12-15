require "./spec_helper"

describe FreeBSD::Jail::Notification do
  it "reports the pid of a single attach and the jid of a single child" do
    attach = FreeBSD::Jail::Notification.new(FreeBSD::Jail::Event::Attach, 4711_i64, false)
    attach.attached_pid.should eq(4711)
    attach.child_jid.should be_nil
    attach.removed?.should be_false

    child = FreeBSD::Jail::Notification.new(FreeBSD::Jail::Event::Child, 12_i64, false)
    child.child_jid.should eq(12)
    child.attached_pid.should be_nil
  end

  it "has no id when several attaches or children were merged" do
    events = FreeBSD::Jail::Event::Attach | FreeBSD::Jail::Event::Child
    note = FreeBSD::Jail::Notification.new(events, 0_i64, true)
    note.attached_pid.should be_nil
    note.child_jid.should be_nil
  end

  it "maps the events to the NOTE_JAIL bits" do
    FreeBSD::Jail::Event::Child.value.should eq(0x80000000_u32)
    FreeBSD::Jail::Event::Set.value.should eq(0x40000000_u32)
    FreeBSD::Jail::Event::Attach.value.should eq(0x20000000_u32)
    FreeBSD::Jail::Event::Remove.value.should eq(0x10000000_u32)
  end
end

{% if flag?(:freebsd) %}
  describe FreeBSD::Jail::Watcher do
    it "watches the jail this process runs in without privileges" do
      watcher = FreeBSD::Jail.watch
      begin
        watcher.wait(10.milliseconds).should be_nil
      ensure
        watcher.close
      end
      watcher.closed?.should be_true
      expect_raises(FreeBSD::Jail::Error, /closed/) { watcher.wait }
    end
  end
{% end %}
