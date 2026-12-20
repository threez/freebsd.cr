require "./spec_helper"
require "file_utils"

# inotify in capability mode: the directory descriptor carries the rights,
# no global path is needed.
describe "FreeBSD::Inotify in capability mode" do
  it_on_capsicum "watches relative to a directory descriptor after cap_enter" do
    pending!("needs FreeBSD 15 inotify(2)") unless INOTIFY_AVAILABLE
    tmp = File.tempname("crin_cap")
    Dir.mkdir_p(tmp)
    begin
      in_sandbox_child do
        rights = [:lookup, :read, :write, :create, :ftruncate, :unlinkat, :fstat]
        dir = FreeBSD::Capsicum::Directory.open(tmp, rights: rights)
        inotify = IN.new
        # The rights that matter for inotify sit on the inotify descriptor:
        # inotify_add / inotify_rm for the calls, read and event to wait.
        FreeBSD::Capsicum::Capability::Rights.new(:read, :event, :inotify_add, :inotify_rm).apply_to(inotify.fd)
        readonly = IN.new
        FreeBSD::Capsicum::Capability::Rights.new(:read, :event).apply_to(readonly.fd)
        FreeBSD::Capsicum.sandbox!

        # A global path is refused in capability mode.
        expect_raises(IN::CapabilityError) { inotify.watch(tmp) }

        wd = inotify.watch(dir.fd, ".", IN::Mask::Create | IN::Mask::Delete)
        dir.open("made", "w", &.print("x"))
        event = inotify.next_event(5.seconds).should_not be_nil
        event.wd.should eq(wd)
        event.mask.should eq(IN::Mask::Create)
        event.name.should eq("made")
        dir.delete("made")
        inotify.next_event(5.seconds).not_nil!.mask.should eq(IN::Mask::Delete)

        inotify.unwatch(wd)
        inotify.next_event(5.seconds).not_nil!.ignored?.should be_true

        # Without the right the descriptor may not get watches (or lose them).
        expect_raises(IN::CapabilityError) { readonly.watch(dir.fd, ".") }
        readonly.close

        # Creating an inotify descriptor is allowed in capability mode too.
        IN.new.close
        inotify.close
        dir.close
      end
    ensure
      FileUtils.rm_rf(tmp)
    end
  end
end
