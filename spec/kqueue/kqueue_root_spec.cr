require "./spec_helper"
require "../jail/spec_helper"

# Root-only (CI): watches a real jail through EVFILT_JAIL / EVFILT_JAILDESC.
describe "FreeBSD::Kqueue (root)" do
  it "reports jail changes, attaches and removal by jid" do
    pending!("requires root") unless KQUEUE_ROOT
    with_test_jail("kq") do |jail|
      kq = K.new
      begin
        kq.watch_jail(jail.jid, tag: 4)
        kq.wait(10.milliseconds).should be_empty

        jail.update("host.hostname": "kq.test")
        event = kq_wait_for(kq, &.filter.jail?).should_not be_nil
        event.ident.should eq(jail.jid)
        event.tag.should eq(4)
        event.jail.not_nil!.events.set?.should be_true

        jail.run("/usr/bin/true")
        event = kq_wait_for(kq) { |e| e.jail.try(&.events.attach?) || false }.should_not be_nil
        event.jail.not_nil!.attached_pid.should_not be_nil

        jail.remove
        kq_wait_for(kq) { |e| e.jail.try(&.removed?) || false }.should_not be_nil
      ensure
        kq.close
      end
    end
  end

  it "watches a jail through its descriptor" do
    pending!("requires root") unless KQUEUE_ROOT
    handle = FreeBSD::Jail.create(name: test_jail_name("kqd"), path: "/", descriptor: true)
    kq = K.new
    begin
      pending!("no jail descriptor") unless handle.descriptor
      kq.watch_jail(handle)
      handle.update("host.hostname": "kqd.test")
      event = kq_wait_for(kq, &.filter.jail_desc?).should_not be_nil
      event.jail.not_nil!.events.set?.should be_true
    ensure
      kq.close
      begin
        handle.remove
      rescue FreeBSD::Jail::NotFoundError
      end
    end
  end
end
