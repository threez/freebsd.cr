require "./spec_helper"
require "file_utils"

# Checks the kevent struct and the filter / flag values this wrapper uses
# against <sys/event.h>.
describe "FreeBSD::Kqueue kernel interface layout" do
  it "matches <sys/event.h>" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% else %}
      cc = ["/usr/bin/cc", "/usr/bin/clang"].find { |path| File::Info.executable?(path) }
      pending!("no C compiler") unless cc
      dir = File.tempname("crkq_layout")
      Dir.mkdir_p(dir)
      begin
        source = File.join(dir, "probe.c")
        binary = File.join(dir, "probe")
        File.write(source, <<-'C')
          #include <sys/types.h>
          #include <sys/event.h>
          #include <stdio.h>
          #include <stddef.h>
          #define O(n, f) printf("%s %zu\n", n, offsetof(struct kevent, f))
          #define I(x) printf("%s %ld\n", #x, (long)(x))
          int main(void) {
            printf("SIZE %zu\n", sizeof(struct kevent));
            O("IDENT", ident); O("FILTER", filter); O("FLAGS", flags); O("FFLAGS", fflags);
            O("DATA", data); O("UDATA", udata); O("EXT", ext);
            I(EVFILT_READ); I(EVFILT_WRITE); I(EVFILT_VNODE); I(EVFILT_PROC); I(EVFILT_SIGNAL);
            I(EVFILT_TIMER); I(EVFILT_USER); I(EVFILT_JAIL); I(EVFILT_JAILDESC);
            I(EV_ADD); I(EV_DELETE); I(EV_CLEAR); I(EV_ONESHOT); I(EV_ERROR); I(EV_EOF);
            I(NOTE_TRIGGER); I(NOTE_NSECONDS);
            I(NOTE_DELETE); I(NOTE_WRITE); I(NOTE_EXTEND); I(NOTE_ATTRIB); I(NOTE_LINK); I(NOTE_RENAME);
            I(NOTE_REVOKE); I(NOTE_OPEN); I(NOTE_CLOSE); I(NOTE_CLOSE_WRITE); I(NOTE_READ);
            I(NOTE_EXIT); I(NOTE_FORK); I(NOTE_EXEC); I(NOTE_TRACK); I(NOTE_TRACKERR); I(NOTE_CHILD);
            I(NOTE_JAIL_CHILD); I(NOTE_JAIL_SET); I(NOTE_JAIL_ATTACH); I(NOTE_JAIL_REMOVE);
            I(NOTE_JAIL_MULTI); I(NOTE_JAIL_CTRLMASK);
            return 0;
          }
          C
        Process.run(cc, [source, "-o", binary], error: STDERR).success?.should be_true
        lines = `#{binary}`.lines.to_h { |line| key, value = line.split(' ', 2); {key, value.to_i64} }
        {
          "SIZE"               => sizeof(LibC::Kevent),
          "IDENT"              => offsetof(LibC::Kevent, @ident),
          "FILTER"             => offsetof(LibC::Kevent, @filter),
          "FLAGS"              => offsetof(LibC::Kevent, @flags),
          "FFLAGS"             => offsetof(LibC::Kevent, @fflags),
          "DATA"               => offsetof(LibC::Kevent, @data),
          "UDATA"              => offsetof(LibC::Kevent, @udata),
          "EXT"                => offsetof(LibC::Kevent, @ext),
          "EVFILT_READ"        => K::Filter::Read.value,
          "EVFILT_WRITE"       => K::Filter::Write.value,
          "EVFILT_VNODE"       => K::Filter::Vnode.value,
          "EVFILT_PROC"        => K::Filter::Proc.value,
          "EVFILT_SIGNAL"      => K::Filter::Signal.value,
          "EVFILT_TIMER"       => K::Filter::Timer.value,
          "EVFILT_USER"        => K::Filter::User.value,
          "EVFILT_JAIL"        => K::Filter::Jail.value,
          "EVFILT_JAILDESC"    => K::Filter::JailDesc.value,
          "EV_ADD"             => LibC::EV_ADD,
          "EV_DELETE"          => LibC::EV_DELETE,
          "EV_CLEAR"           => LibC::EV_CLEAR,
          "EV_ONESHOT"         => LibC::EV_ONESHOT,
          "EV_ERROR"           => LibC::EV_ERROR,
          "EV_EOF"             => LibC::EV_EOF,
          "NOTE_TRIGGER"       => LibC::NOTE_TRIGGER,
          "NOTE_NSECONDS"      => LibKqueue::NOTE_NSECONDS,
          "NOTE_DELETE"        => K::VnodeEvent::Delete.value,
          "NOTE_WRITE"         => K::VnodeEvent::Write.value,
          "NOTE_EXTEND"        => K::VnodeEvent::Extend.value,
          "NOTE_ATTRIB"        => K::VnodeEvent::Attrib.value,
          "NOTE_LINK"          => K::VnodeEvent::Link.value,
          "NOTE_RENAME"        => K::VnodeEvent::Rename.value,
          "NOTE_REVOKE"        => K::VnodeEvent::Revoke.value,
          "NOTE_OPEN"          => K::VnodeEvent::Open.value,
          "NOTE_CLOSE"         => K::VnodeEvent::Close.value,
          "NOTE_CLOSE_WRITE"   => K::VnodeEvent::CloseWrite.value,
          "NOTE_READ"          => K::VnodeEvent::Read.value,
          "NOTE_EXIT"          => K::ProcEvent::Exit.value,
          "NOTE_FORK"          => K::ProcEvent::Fork.value,
          "NOTE_EXEC"          => K::ProcEvent::Exec.value,
          "NOTE_TRACK"         => K::ProcEvent::Track.value,
          "NOTE_TRACKERR"      => K::ProcEvent::TrackError.value,
          "NOTE_CHILD"         => K::ProcEvent::Child.value,
          "NOTE_JAIL_CHILD"    => FreeBSD::Jail::Event::Child.value,
          "NOTE_JAIL_SET"      => FreeBSD::Jail::Event::Set.value,
          "NOTE_JAIL_ATTACH"   => FreeBSD::Jail::Event::Attach.value,
          "NOTE_JAIL_REMOVE"   => FreeBSD::Jail::Event::Remove.value,
          "NOTE_JAIL_MULTI"    => LibKqueue::NOTE_JAIL_MULTI,
          "NOTE_JAIL_CTRLMASK" => LibKqueue::NOTE_JAIL_CTRLMASK,
        }.each { |key, value| {key, lines[key]}.should eq({key, value.to_i64}) }
      ensure
        FileUtils.rm_rf(dir)
      end
    {% end %}
  end
end
