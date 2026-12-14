require "../spec_helper"
require "file_utils"
require "../../src/freebsd/audit"

private alias PipeIOC = FreeBSD::Audit::Pipe::IOC

# Checks the mirrored auditpipe(4) structs and ioctl numbers against the
# system headers.
describe "FreeBSD::Audit kernel interface layout" do
  it "matches <security/audit/audit_ioctl.h>" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    cc = ["/usr/bin/cc", "/usr/bin/clang"].find { |path| File::Info.executable?(path) }
    pending!("no C compiler") unless cc
    dir = File.tempname("craudit_layout")
    Dir.mkdir_p(dir)
    begin
      source = File.join(dir, "probe.c")
      binary = File.join(dir, "probe")
      File.write(source, <<-'C')
        #include <sys/types.h>
        #include <sys/ioctl.h>
        #include <bsm/audit.h>
        #include <security/audit/audit_ioctl.h>
        #include <stdio.h>
        #include <stddef.h>
        #define S(n, t) printf("%s %zu\n", n, sizeof(t))
        #define I(x) printf("%s %lu\n", #x, (unsigned long)(x))
        int main(void) {
          S("AuMask", au_mask_t); S("AuditpipePreselect", struct auditpipe_ioctl_preselect);
          printf("mask_offset %zu\n", offsetof(struct auditpipe_ioctl_preselect, aip_mask));
          I(AUDITPIPE_GET_QLEN); I(AUDITPIPE_GET_QLIMIT); I(AUDITPIPE_SET_QLIMIT);
          I(AUDITPIPE_GET_QLIMIT_MIN); I(AUDITPIPE_GET_QLIMIT_MAX);
          I(AUDITPIPE_GET_PRESELECT_FLAGS); I(AUDITPIPE_SET_PRESELECT_FLAGS);
          I(AUDITPIPE_GET_PRESELECT_NAFLAGS); I(AUDITPIPE_SET_PRESELECT_NAFLAGS);
          I(AUDITPIPE_SET_PRESELECT_AUID); I(AUDITPIPE_DELETE_PRESELECT_AUID);
          I(AUDITPIPE_FLUSH_PRESELECT_AUID); I(AUDITPIPE_GET_PRESELECT_MODE);
          I(AUDITPIPE_SET_PRESELECT_MODE); I(AUDITPIPE_FLUSH); I(AUDITPIPE_GET_MAXAUDITDATA);
          I(AUDITPIPE_GET_INSERTS); I(AUDITPIPE_GET_READS); I(AUDITPIPE_GET_DROPS);
          I(AUDITPIPE_GET_TRUNCATES); I(AUDITPIPE_PRESELECT_MODE_TRAIL); I(AUDITPIPE_PRESELECT_MODE_LOCAL);
          return 0;
        }
        C
      Process.run(cc, [source, "-o", binary], error: STDERR).success?.should be_true
      lines = `#{binary}`.lines.to_h { |line| key, value = line.split(' ', 2); {key, value.to_u64} }
      lines["AuMask"].should eq(sizeof(LibBsm::AuMask))
      lines["AuditpipePreselect"].should eq(sizeof(LibBsm::AuditpipePreselect))
      lines["mask_offset"].should eq(offsetof(LibBsm::AuditpipePreselect, @mask))
      {
        "GET_QLEN" => PipeIOC::GET_QLEN, "GET_QLIMIT" => PipeIOC::GET_QLIMIT, "SET_QLIMIT" => PipeIOC::SET_QLIMIT,
        "GET_QLIMIT_MIN" => PipeIOC::GET_QLIMIT_MIN, "GET_QLIMIT_MAX" => PipeIOC::GET_QLIMIT_MAX,
        "GET_PRESELECT_FLAGS" => PipeIOC::GET_PRESELECT_FLAGS, "SET_PRESELECT_FLAGS" => PipeIOC::SET_PRESELECT_FLAGS,
        "GET_PRESELECT_NAFLAGS" => PipeIOC::GET_PRESELECT_NAFLAGS, "SET_PRESELECT_NAFLAGS" => PipeIOC::SET_PRESELECT_NAFLAGS,
        "SET_PRESELECT_AUID" => PipeIOC::SET_PRESELECT_AUID, "DELETE_PRESELECT_AUID" => PipeIOC::DELETE_PRESELECT_AUID,
        "FLUSH_PRESELECT_AUID" => PipeIOC::FLUSH_PRESELECT_AUID, "GET_PRESELECT_MODE" => PipeIOC::GET_PRESELECT_MODE,
        "SET_PRESELECT_MODE" => PipeIOC::SET_PRESELECT_MODE, "FLUSH" => PipeIOC::FLUSH,
        "GET_MAXAUDITDATA" => PipeIOC::GET_MAXAUDITDATA, "GET_INSERTS" => PipeIOC::GET_INSERTS,
        "GET_READS" => PipeIOC::GET_READS, "GET_DROPS" => PipeIOC::GET_DROPS, "GET_TRUNCATES" => PipeIOC::GET_TRUNCATES,
      }.each { |name, value| lines["AUDITPIPE_#{name}"].should eq(value) }
      lines["AUDITPIPE_PRESELECT_MODE_TRAIL"].should eq(FreeBSD::Audit::Pipe::PRESELECT_MODE_TRAIL)
      lines["AUDITPIPE_PRESELECT_MODE_LOCAL"].should eq(FreeBSD::Audit::Pipe::PRESELECT_MODE_LOCAL)
    ensure
      FileUtils.rm_rf(dir)
    end
  end
end
