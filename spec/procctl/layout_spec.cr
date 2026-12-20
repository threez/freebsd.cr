require "./spec_helper"
require "file_utils"

private alias P = FreeBSD::Procctl

# Checks the mirrored procctl structs and constants against <sys/procctl.h>.
describe "FreeBSD::Procctl kernel interface layout" do
  it "matches <sys/procctl.h>" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% else %}
      cc = ["/usr/bin/cc", "/usr/bin/clang"].find { |path| File::Info.executable?(path) }
      pending!("no C compiler") unless cc
      dir = File.tempname("crprocctl_layout")
      Dir.mkdir_p(dir)
      begin
        source = File.join(dir, "probe.c")
        binary = File.join(dir, "probe")
        File.write(source, <<-'C')
          #include <sys/types.h>
          #include <sys/procctl.h>
          #include <stdio.h>
          #include <stddef.h>
          #define S(n, t) printf("%s %zu\n", n, sizeof(struct t))
          #define O(n, t, f) printf("%s %zu\n", n, offsetof(struct t, f))
          #define I(x) printf("%s %ld\n", #x, (long)(x))
          int main(void) {
            S("RS.SIZE", procctl_reaper_status); O("RS.PID", procctl_reaper_status, rs_pid);
            O("RS.REAPER", procctl_reaper_status, rs_reaper);
            S("PI.SIZE", procctl_reaper_pidinfo); O("PI.FLAGS", procctl_reaper_pidinfo, pi_flags);
            S("RP.SIZE", procctl_reaper_pids); O("RP.PIDS", procctl_reaper_pids, rp_pids);
            S("RK.SIZE", procctl_reaper_kill); O("RK.KILLED", procctl_reaper_kill, rk_killed);
            O("RK.FPID", procctl_reaper_kill, rk_fpid);
            I(PROC_REAP_ACQUIRE); I(PROC_REAP_RELEASE); I(PROC_REAP_STATUS); I(PROC_REAP_GETPIDS);
            I(PROC_REAP_KILL); I(PROC_TRACE_CTL); I(PROC_TRACE_STATUS); I(PROC_TRAPCAP_CTL);
            I(PROC_TRAPCAP_STATUS); I(PROC_PDEATHSIG_CTL); I(PROC_PDEATHSIG_STATUS); I(PROC_ASLR_CTL);
            I(PROC_ASLR_STATUS); I(PROC_PROTMAX_CTL); I(PROC_PROTMAX_STATUS); I(PROC_STACKGAP_CTL);
            I(PROC_STACKGAP_STATUS); I(PROC_NO_NEW_PRIVS_CTL); I(PROC_NO_NEW_PRIVS_STATUS);
            I(PROC_WXMAP_CTL); I(PROC_WXMAP_STATUS); I(PROC_LOGSIGEXIT_CTL); I(PROC_LOGSIGEXIT_STATUS);
            I(PROC_SPROTECT); I(P_PID); I(P_PGID);
            I(REAPER_PIDINFO_VALID); I(REAPER_PIDINFO_CHILD); I(REAPER_PIDINFO_REAPER);
            I(REAPER_PIDINFO_ZOMBIE); I(REAPER_PIDINFO_STOPPED); I(REAPER_PIDINFO_EXITING);
            I(REAPER_STATUS_OWNED); I(REAPER_STATUS_REALINIT);
            I(REAPER_KILL_CHILDREN); I(REAPER_KILL_SUBTREE);
            I(PROC_STACKGAP_ENABLE); I(PROC_STACKGAP_DISABLE); I(PROC_STACKGAP_ENABLE_EXEC);
            I(PROC_STACKGAP_DISABLE_EXEC); I(PROC_WX_MAPPINGS_PERMIT); I(PROC_WX_MAPPINGS_DISALLOW_EXEC);
            I(PROC_WXORX_ENFORCE); I(PROC_ASLR_ACTIVE); I(PROC_PROTMAX_ACTIVE);
            I(PROC_ASLR_FORCE_ENABLE); I(PROC_TRACE_CTL_DISABLE_EXEC); I(PROC_LOGSIGEXIT_CTL_NOFORCE);
            I(PROC_LOGSIGEXIT_CTL_FORCE_ENABLE); I(PROC_LOGSIGEXIT_CTL_FORCE_DISABLE);
            I(PPROT_SET); I(PPROT_CLEAR); I(PPROT_DESCEND); I(PPROT_INHERIT);
            return 0;
          }
          C
        Process.run(cc, [source, "-o", binary], error: STDERR).success?.should be_true
        lines = `#{binary}`.lines.to_h { |line| key, value = line.split(' ', 2); {key, value.to_i64} }
        {
          "RS.SIZE"   => sizeof(LibProcctl::ReaperStatus),
          "RS.PID"    => offsetof(LibProcctl::ReaperStatus, @rs_pid),
          "RS.REAPER" => offsetof(LibProcctl::ReaperStatus, @rs_reaper),
          "PI.SIZE"   => sizeof(LibProcctl::ReaperPidInfo),
          "PI.FLAGS"  => offsetof(LibProcctl::ReaperPidInfo, @pi_flags),
          "RP.SIZE"   => sizeof(LibProcctl::ReaperPids),
          "RP.PIDS"   => offsetof(LibProcctl::ReaperPids, @rp_pids),
          "RK.SIZE"   => sizeof(LibProcctl::ReaperKill),
          "RK.KILLED" => offsetof(LibProcctl::ReaperKill, @rk_killed),
          "RK.FPID"   => offsetof(LibProcctl::ReaperKill, @rk_fpid),

          "PROC_REAP_ACQUIRE"        => LibProcctl::PROC_REAP_ACQUIRE,
          "PROC_REAP_RELEASE"        => LibProcctl::PROC_REAP_RELEASE,
          "PROC_REAP_STATUS"         => LibProcctl::PROC_REAP_STATUS,
          "PROC_REAP_GETPIDS"        => LibProcctl::PROC_REAP_GETPIDS,
          "PROC_REAP_KILL"           => LibProcctl::PROC_REAP_KILL,
          "PROC_SPROTECT"            => LibProcctl::PROC_SPROTECT,
          "PROC_TRACE_CTL"           => LibProcctl::PROC_TRACE_CTL,
          "PROC_TRACE_STATUS"        => LibProcctl::PROC_TRACE_STATUS,
          "PROC_TRAPCAP_CTL"         => LibProcctl::PROC_TRAPCAP_CTL,
          "PROC_TRAPCAP_STATUS"      => LibProcctl::PROC_TRAPCAP_STATUS,
          "PROC_PDEATHSIG_CTL"       => LibProcctl::PROC_PDEATHSIG_CTL,
          "PROC_PDEATHSIG_STATUS"    => LibProcctl::PROC_PDEATHSIG_STATUS,
          "PROC_ASLR_CTL"            => LibProcctl::PROC_ASLR_CTL,
          "PROC_ASLR_STATUS"         => LibProcctl::PROC_ASLR_STATUS,
          "PROC_PROTMAX_CTL"         => LibProcctl::PROC_PROTMAX_CTL,
          "PROC_PROTMAX_STATUS"      => LibProcctl::PROC_PROTMAX_STATUS,
          "PROC_STACKGAP_CTL"        => LibProcctl::PROC_STACKGAP_CTL,
          "PROC_STACKGAP_STATUS"     => LibProcctl::PROC_STACKGAP_STATUS,
          "PROC_NO_NEW_PRIVS_CTL"    => LibProcctl::PROC_NO_NEW_PRIVS_CTL,
          "PROC_NO_NEW_PRIVS_STATUS" => LibProcctl::PROC_NO_NEW_PRIVS_STATUS,
          "PROC_WXMAP_CTL"           => LibProcctl::PROC_WXMAP_CTL,
          "PROC_WXMAP_STATUS"        => LibProcctl::PROC_WXMAP_STATUS,
          "PROC_LOGSIGEXIT_CTL"      => LibProcctl::PROC_LOGSIGEXIT_CTL,
          "PROC_LOGSIGEXIT_STATUS"   => LibProcctl::PROC_LOGSIGEXIT_STATUS,
          "P_PID"                    => LibProcctl::P_PID,
          "P_PGID"                   => LibProcctl::P_PGID,

          "REAPER_PIDINFO_VALID"   => LibProcctl::REAPER_PIDINFO_VALID,
          "REAPER_PIDINFO_CHILD"   => LibProcctl::REAPER_PIDINFO_CHILD,
          "REAPER_PIDINFO_REAPER"  => LibProcctl::REAPER_PIDINFO_REAPER,
          "REAPER_PIDINFO_ZOMBIE"  => LibProcctl::REAPER_PIDINFO_ZOMBIE,
          "REAPER_PIDINFO_STOPPED" => LibProcctl::REAPER_PIDINFO_STOPPED,
          "REAPER_PIDINFO_EXITING" => LibProcctl::REAPER_PIDINFO_EXITING,
          "REAPER_STATUS_OWNED"    => LibProcctl::REAPER_STATUS_OWNED,
          "REAPER_STATUS_REALINIT" => LibProcctl::REAPER_STATUS_REALINIT,
          "REAPER_KILL_CHILDREN"   => LibProcctl::REAPER_KILL_CHILDREN,
          "REAPER_KILL_SUBTREE"    => LibProcctl::REAPER_KILL_SUBTREE,

          # Values the Crystal API hard-codes.
          "PROC_STACKGAP_ENABLE"              => P::StackGap::Enable.value,
          "PROC_STACKGAP_DISABLE"             => P::StackGap::Disable.value,
          "PROC_STACKGAP_ENABLE_EXEC"         => P::StackGap::EnableExec.value,
          "PROC_STACKGAP_DISABLE_EXEC"        => P::StackGap::DisableExec.value,
          "PROC_WX_MAPPINGS_PERMIT"           => P::WxMap::Permit.value,
          "PROC_WX_MAPPINGS_DISALLOW_EXEC"    => P::WxMap::DisallowExec.value,
          "PROC_WXORX_ENFORCE"                => P::WxMap::Enforce.value,
          "PROC_ASLR_ACTIVE"                  => P::ACTIVE_BIT,
          "PROC_PROTMAX_ACTIVE"               => P::ACTIVE_BIT,
          "PROC_ASLR_FORCE_ENABLE"            => P::Policy::ForceEnable.value + 1,
          "PROC_TRACE_CTL_DISABLE_EXEC"       => P::Trace::DisableExec.value,
          "PROC_LOGSIGEXIT_CTL_NOFORCE"       => 1,
          "PROC_LOGSIGEXIT_CTL_FORCE_ENABLE"  => 2,
          "PROC_LOGSIGEXIT_CTL_FORCE_DISABLE" => 3,
          "PPROT_SET"                         => 1,
          "PPROT_CLEAR"                       => 2,
          "PPROT_DESCEND"                     => 0x10,
          "PPROT_INHERIT"                     => 0x20,
        }.each { |key, value| {key, lines[key]}.should eq({key, value.to_i64}) }

        # The Cmd numbers (defined on every platform) equal the Lib ones.
        P::Cmd::PDEATHSIG_CTL.should eq(LibProcctl::PROC_PDEATHSIG_CTL)
        P::Cmd::ASLR_STATUS.should eq(LibProcctl::PROC_ASLR_STATUS)
        P::Cmd::WXMAP_CTL.should eq(LibProcctl::PROC_WXMAP_CTL)
        P::Cmd::SPROTECT.should eq(LibProcctl::PROC_SPROTECT)
      ensure
        FileUtils.rm_rf(dir)
      end
    {% end %}
  end
end
