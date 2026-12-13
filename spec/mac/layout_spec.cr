require "./spec_helper"

# Checks the mirrored libugidfw structs against the system headers.
describe "FreeBSD::MAC kernel interface layout" do
  it "matches <security/mac_bsdextended/mac_bsdextended.h>" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    cc = ["/usr/bin/cc", "/usr/bin/clang"].find { |path| File::Info.executable?(path) }
    pending!("no C compiler") unless cc
    dir = File.tempname("crmac_layout")
    Dir.mkdir_p(dir)
    begin
      source = File.join(dir, "probe.c")
      binary = File.join(dir, "probe")
      File.write(source, <<-'C')
        #include <sys/types.h>
        #include <sys/mount.h>
        #include <security/mac_bsdextended/mac_bsdextended.h>
        #include <stdio.h>
        #include <stddef.h>
        #define S(n, t) printf("%s %zu\n", n, sizeof(struct t))
        #define O(n, t, f) printf("%s %zu\n", n, offsetof(struct t, f))
        #define I(x) printf("%s %lu\n", #x, (unsigned long)(x))
        int main(void) {
          S("Subject", mac_bsdextended_subject); S("Object", mac_bsdextended_object); S("Rule", mac_bsdextended_rule);
          O("Subject.prison", mac_bsdextended_subject, mbs_prison); O("Object.fsid", mac_bsdextended_object, mbo_fsid);
          O("Object.type", mac_bsdextended_object, mbo_type); O("Rule.object", mac_bsdextended_rule, mbr_object);
          O("Rule.mode", mac_bsdextended_rule, mbr_mode);
          I(MB_VERSION); I(MBI_EXEC); I(MBI_WRITE); I(MBI_READ); I(MBI_ADMIN); I(MBI_STAT); I(MBI_APPEND);
          I(MBO_TYPE_REG); I(MBO_TYPE_FIFO); I(MBO_ALL_TYPE); I(MBO_TYPE_DEFINED); I(MBS_PRISON_DEFINED);
          return 0;
        }
        C
      Process.run(cc, [source, "-o", binary], error: STDERR).success?.should be_true
      lines = `#{binary}`.lines.to_h { |line| key, value = line.split(' ', 2); {key, value.to_u64} }
      lines["Subject"].should eq(sizeof(LibUgidfw::Subject))
      lines["Object"].should eq(sizeof(LibUgidfw::Object))
      lines["Rule"].should eq(sizeof(LibUgidfw::Rule))
      lines["Subject.prison"].should eq(offsetof(LibUgidfw::Subject, @prison))
      lines["Object.fsid"].should eq(offsetof(LibUgidfw::Object, @fsid))
      lines["Object.type"].should eq(offsetof(LibUgidfw::Object, @type))
      lines["Rule.object"].should eq(offsetof(LibUgidfw::Rule, @object))
      lines["Rule.mode"].should eq(offsetof(LibUgidfw::Rule, @mode))
      lines["MB_VERSION"].should eq(LibUgidfw::MB_VERSION)
      lines["MBI_EXEC"].should eq(FreeBSD::MAC::BSDExtended::Mode::Exec.value)
      lines["MBI_WRITE"].should eq(FreeBSD::MAC::BSDExtended::Mode::Write.value)
      lines["MBI_READ"].should eq(FreeBSD::MAC::BSDExtended::Mode::Read.value)
      lines["MBI_ADMIN"].should eq(FreeBSD::MAC::BSDExtended::Mode::Admin.value)
      lines["MBI_STAT"].should eq(FreeBSD::MAC::BSDExtended::Mode::Stat.value)
      lines["MBI_APPEND"].should eq(FreeBSD::MAC::BSDExtended::Mode::Append.value)
      lines["MBO_TYPE_REG"].should eq(FreeBSD::MAC::BSDExtended::ObjectType::Regular.value)
      lines["MBO_TYPE_FIFO"].should eq(FreeBSD::MAC::BSDExtended::ObjectType::Fifo.value)
      lines["MBO_ALL_TYPE"].should eq(FreeBSD::MAC::BSDExtended::ObjectType::All.value)
      lines["MBO_TYPE_DEFINED"].should eq(0x80)
      lines["MBS_PRISON_DEFINED"].should eq(0x04)
    ensure
      FileUtils.rm_rf(dir)
    end
  end
end
