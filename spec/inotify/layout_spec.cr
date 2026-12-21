require "./spec_helper"
require "file_utils"

# Checks the record layout and flag values against <sys/inotify.h>.
describe "FreeBSD::Inotify kernel interface layout" do
  it "matches <sys/inotify.h>" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% else %}
      cc = ["/usr/bin/cc", "/usr/bin/clang"].find { |path| File::Info.executable?(path) }
      pending!("no C compiler") unless cc
      pending!("no <sys/inotify.h> (FreeBSD 15)") unless File.exists?("/usr/include/sys/inotify.h")
      dir = File.tempname("crin_layout")
      Dir.mkdir_p(dir)
      begin
        source = File.join(dir, "probe.c")
        binary = File.join(dir, "probe")
        File.write(source, <<-'C')
          #include <sys/types.h>
          #include <sys/inotify.h>
          #include <stdio.h>
          #include <stddef.h>
          #define I(x) printf("%s %ld\n", #x, (long)(x))
          int main(void) {
            printf("HEADER %zu\n", offsetof(struct inotify_event, name));
            printf("OFF_WD %zu\n", offsetof(struct inotify_event, wd));
            printf("OFF_MASK %zu\n", offsetof(struct inotify_event, mask));
            printf("OFF_COOKIE %zu\n", offsetof(struct inotify_event, cookie));
            printf("OFF_LEN %zu\n", offsetof(struct inotify_event, len));
            I(IN_NONBLOCK); I(IN_CLOEXEC);
            I(IN_ACCESS); I(IN_MODIFY); I(IN_ATTRIB); I(IN_CLOSE_WRITE); I(IN_CLOSE_NOWRITE); I(IN_CLOSE);
            I(IN_OPEN); I(IN_MOVED_FROM); I(IN_MOVED_TO); I(IN_MOVE); I(IN_CREATE); I(IN_DELETE);
            I(IN_DELETE_SELF); I(IN_MOVE_SELF); I(IN_ALL_EVENTS);
            I(IN_ONLYDIR); I(IN_DONT_FOLLOW); I(IN_EXCL_UNLINK); I(IN_MASK_CREATE); I(IN_MASK_ADD);
            I(IN_ONESHOT); I(IN_UNMOUNT); I(IN_Q_OVERFLOW); I(IN_IGNORED); I(IN_ISDIR);
            return 0;
          }
          C
        Process.run(cc, [source, "-o", binary], error: STDERR).success?.should be_true
        lines = `#{binary}`.lines.to_h { |line| key, value = line.split(' ', 2); {key, value.to_i64} }
        {
          "HEADER"           => IN::Event::HEADER_SIZE,
          "OFF_WD"           => 0,
          "OFF_MASK"         => 4,
          "OFF_COOKIE"       => 8,
          "OFF_LEN"          => 12,
          "IN_NONBLOCK"      => LibInotify::IN_NONBLOCK,
          "IN_CLOEXEC"       => LibInotify::IN_CLOEXEC,
          "IN_ACCESS"        => IN::Mask::Access.value,
          "IN_MODIFY"        => IN::Mask::Modify.value,
          "IN_ATTRIB"        => IN::Mask::Attrib.value,
          "IN_CLOSE_WRITE"   => IN::Mask::CloseWrite.value,
          "IN_CLOSE_NOWRITE" => IN::Mask::CloseNowrite.value,
          "IN_CLOSE"         => IN::Mask::Close.value,
          "IN_OPEN"          => IN::Mask::Open.value,
          "IN_MOVED_FROM"    => IN::Mask::MovedFrom.value,
          "IN_MOVED_TO"      => IN::Mask::MovedTo.value,
          "IN_MOVE"          => IN::Mask::Move.value,
          "IN_CREATE"        => IN::Mask::Create.value,
          "IN_DELETE"        => IN::Mask::Delete.value,
          "IN_DELETE_SELF"   => IN::Mask::DeleteSelf.value,
          "IN_MOVE_SELF"     => IN::Mask::MoveSelf.value,
          "IN_ALL_EVENTS"    => IN::Mask::AllEvents.value,
          "IN_ONLYDIR"       => IN::Mask::OnlyDir.value,
          "IN_DONT_FOLLOW"   => IN::Mask::DontFollow.value,
          "IN_EXCL_UNLINK"   => IN::Mask::ExclUnlink.value,
          "IN_MASK_CREATE"   => IN::Mask::MaskCreate.value,
          "IN_MASK_ADD"      => IN::Mask::MaskAdd.value,
          "IN_ONESHOT"       => IN::Mask::OneShot.value,
          "IN_UNMOUNT"       => IN::Mask::Unmount.value,
          "IN_Q_OVERFLOW"    => IN::Mask::QOverflow.value,
          "IN_IGNORED"       => IN::Mask::Ignored.value,
          "IN_ISDIR"         => IN::Mask::IsDir.value,
        }.each { |key, value| {key, lines[key]}.should eq({key, value.to_i64}) }
      ensure
        FileUtils.rm_rf(dir)
      end
    {% end %}
  end
end
