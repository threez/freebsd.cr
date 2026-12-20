require "./spec_helper"

# Decoding of raw kevent fields: pure logic, runs on any platform.
describe FreeBSD::Kqueue::Event do
  it "decodes a process exit with the wait status" do
    event = K::Event.new(K::Filter::Proc, 4711_u64, 0x8020_u16, 0x80000000_u32, 3_i64 << 8, 9_u64)
    event.exited?.should be_true
    event.pid.should eq(4711)
    event.exit_status.not_nil!.exit_code.should eq(3)
    event.proc_events.should eq(K::ProcEvent::Exit)
    event.eof?.should be_true
    event.tag.should eq(9)
    event.parent_pid.should be_nil
  end

  it "decodes fork, exec and tracked children" do
    event = K::Event.new(K::Filter::Proc, 10_u64, 0x20_u16, 0x40000000_u32 | 0x20000000_u32, 0_i64)
    event.proc_events.should eq(K::ProcEvent::Fork | K::ProcEvent::Exec)
    event.exited?.should be_false
    event.exit_status.should be_nil

    child = K::Event.new(K::Filter::Proc, 11_u64, 0x20_u16, 0x4_u32, 10_i64)
    child.proc_events.child?.should be_true
    child.parent_pid.should eq(10)
  end

  it "decodes signals, timers and vnodes" do
    sig = K::Event.new(K::Filter::Signal, ::Signal::HUP.value.to_u64, 0_u16, 0_u32, 2_i64)
    sig.signal.should eq(::Signal::HUP)
    sig.count.should eq(2)
    K::Event.new(K::Filter::Timer, 1_u64, 0_u16, 0_u32, 5_i64).signal.should be_nil

    vnode = K::Event.new(K::Filter::Vnode, 5_u64, 0_u16, 0x0002_u32 | 0x0200_u32, 0_i64)
    vnode.vnode_events.should eq(K::VnodeEvent::Write | K::VnodeEvent::CloseWrite)
  end

  it "decodes jail reports like Jail::Watcher does" do
    event = K::Event.new(K::Filter::Jail, 3_u64, 0_u16, 0x20000000_u32, 4711_i64)
    note = event.jail.not_nil!
    note.attached_pid.should eq(4711)
    note.removed?.should be_false

    multi = K::Event.new(K::Filter::JailDesc, 3_u64, 0_u16, 0x80000000_u32 | 0x08000000_u32, 2_i64).jail.not_nil!
    multi.child_jid.should be_nil
    multi.events.child?.should be_true

    removed = K::Event.new(K::Filter::Jail, 3_u64, 0_u16, 0x10000000_u32, 0_i64).jail.not_nil!
    removed.removed?.should be_true
    K::Event.new(K::Filter::Proc, 3_u64, 0_u16, 0_u32, 0_i64).jail.should be_nil
  end

  it "flags error events" do
    K::Event.new(K::Filter::Proc, 1_u64, 0x4000_u16, 0_u32, 12_i64).error?.should be_true
  end

  it "has the classic vnode change set" do
    K::VnodeEvent.changes.should eq(K::VnodeEvent::Delete | K::VnodeEvent::Write | K::VnodeEvent::Extend |
                                    K::VnodeEvent::Attrib | K::VnodeEvent::Link | K::VnodeEvent::Rename |
                                    K::VnodeEvent::Revoke)
  end
end
