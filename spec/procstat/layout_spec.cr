require "./spec_helper"

# Checks the kinfo_proc / kinfo_vmentry offsets and the mirrored
# libprocstat structs against the system headers.
describe "FreeBSD::Procstat kernel interface layout" do
  it "matches <sys/user.h> and <libprocstat.h>" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    cc = ["/usr/bin/cc", "/usr/bin/clang"].find { |path| File::Info.executable?(path) }
    pending!("no C compiler") unless cc
    dir = File.tempname("crprocstat_layout")
    Dir.mkdir_p(dir)
    begin
      source = File.join(dir, "probe.c")
      binary = File.join(dir, "probe")
      File.write(source, <<-'C')
        #include <sys/param.h>
        #include <sys/queue.h>
        #include <sys/socket.h>
        #include <sys/sysctl.h>
        #include <sys/user.h>
        #include <sys/resource.h>
        #include <libprocstat.h>
        #include <stdio.h>
        #include <stddef.h>
        #define S(n, t) printf("%s %zu\n", n, sizeof(struct t))
        #define O(n, t, f) printf("%s %zu\n", n, offsetof(struct t, f))
        #define I(x) printf("%s %ld\n", #x, (long)(x))
        int main(void) {
          S("KP.SIZE", kinfo_proc); O("KP.WCHAN", kinfo_proc, ki_wchan); O("KP.PID", kinfo_proc, ki_pid);
          O("KP.PPID", kinfo_proc, ki_ppid); O("KP.PGID", kinfo_proc, ki_pgid); O("KP.TPGID", kinfo_proc, ki_tpgid);
          O("KP.SID", kinfo_proc, ki_sid); O("KP.UID", kinfo_proc, ki_uid); O("KP.RUID", kinfo_proc, ki_ruid);
          O("KP.SVUID", kinfo_proc, ki_svuid); O("KP.RGID", kinfo_proc, ki_rgid); O("KP.SVGID", kinfo_proc, ki_svgid);
          O("KP.NGROUPS", kinfo_proc, ki_ngroups); O("KP.GROUPS", kinfo_proc, ki_groups); O("KP.VSIZE", kinfo_proc, ki_size);
          O("KP.RSSIZE", kinfo_proc, ki_rssize); O("KP.TSIZE", kinfo_proc, ki_tsize); O("KP.DSIZE", kinfo_proc, ki_dsize);
          O("KP.SSIZE", kinfo_proc, ki_ssize); O("KP.PCTCPU", kinfo_proc, ki_pctcpu); O("KP.RUNTIME", kinfo_proc, ki_runtime);
          O("KP.START", kinfo_proc, ki_start); O("KP.CHILDTIME", kinfo_proc, ki_childtime); O("KP.FLAG", kinfo_proc, ki_flag);
          O("KP.STAT", kinfo_proc, ki_stat); O("KP.NICE", kinfo_proc, ki_nice); O("KP.TDNAME", kinfo_proc, ki_tdname);
          O("KP.WMESG", kinfo_proc, ki_wmesg); O("KP.LOGIN", kinfo_proc, ki_login); O("KP.COMM", kinfo_proc, ki_comm);
          O("KP.EMUL", kinfo_proc, ki_emul); O("KP.MORETDNAME", kinfo_proc, ki_moretdname); O("KP.TDEV", kinfo_proc, ki_tdev);
          O("KP.ONCPU", kinfo_proc, ki_oncpu); O("KP.LASTCPU", kinfo_proc, ki_lastcpu); O("KP.FIBNUM", kinfo_proc, ki_fibnum);
          O("KP.JID", kinfo_proc, ki_jid); O("KP.NUMTHREADS", kinfo_proc, ki_numthreads); O("KP.TID", kinfo_proc, ki_tid);
          O("KP.PRI", kinfo_proc, ki_pri); O("KP.RUSAGE", kinfo_proc, ki_rusage); O("KP.RUSAGE_CH", kinfo_proc, ki_rusage_ch);
          I(COMMLEN); I(WMESGLEN); I(LOGNAMELEN); I(TDNAMLEN); I(MAXCOMLEN); I(KI_EMULNAMELEN); I(KI_NGROUPS);
          S("RUSAGE_SIZE", rusage); O("PRI.LEVEL", priority, pri_level);
          S("KVE.SIZE", kinfo_vmentry); O("KVE.TYPE", kinfo_vmentry, kve_type); O("KVE.START", kinfo_vmentry, kve_start);
          O("KVE.END", kinfo_vmentry, kve_end); O("KVE.OFFSET", kinfo_vmentry, kve_offset); O("KVE.VN_FILEID", kinfo_vmentry, kve_vn_fileid);
          O("KVE.FLAGS", kinfo_vmentry, kve_flags); O("KVE.RESIDENT", kinfo_vmentry, kve_resident);
          O("KVE.PRIVATE_RESIDENT", kinfo_vmentry, kve_private_resident); O("KVE.PROTECTION", kinfo_vmentry, kve_protection);
          O("KVE.REF_COUNT", kinfo_vmentry, kve_ref_count); O("KVE.SHADOW_COUNT", kinfo_vmentry, kve_shadow_count);
          O("KVE.VN_TYPE", kinfo_vmentry, kve_vn_type); O("KVE.VN_SIZE", kinfo_vmentry, kve_vn_size);
          O("KVE.VN_MODE", kinfo_vmentry, kve_vn_mode); O("KVE.PATH", kinfo_vmentry, kve_path);
          S("Filestat", filestat); O("Filestat.offset", filestat, fs_offset); O("Filestat.next", filestat, next);
          O("Filestat.cap_rights", filestat, fs_cap_rights);
          S("Sockstat", sockstat); O("Sockstat.sa_local", sockstat, sa_local); O("Sockstat.sa_peer", sockstat, sa_peer);
          O("Sockstat.dname", sockstat, dname); O("Sockstat.recvq", sockstat, recvq);
          S("Vnstat", vnstat); O("Vnstat.mntdir", vnstat, vn_mntdir); O("Vnstat.devname", vnstat, vn_devname);
          S("Ptsstat", ptsstat); S("Pipestat", pipestat); S("Rlimit", rlimit);
          I(KERN_PROC_ALL); I(KERN_PROC_PID); I(KERN_PROC_PGRP); I(KERN_PROC_UID); I(KERN_PROC_RUID); I(KERN_PROC_PROC);
          I(KERN_PROC_RGID); I(KERN_PROC_GID); I(KERN_PROC_INC_THREAD); I(RLIM_NLIMITS);
          I(PS_FST_TYPE_INOTIFY); I(PS_FST_UFLAG_CTTY); I(PS_FST_FFLAG_HASLOCK); I(KVME_TYPE_GUARD); I(KVME_FLAG_USER_WIRED);
          return 0;
        }
        C
      Process.run(cc, [source, "-o", binary, "-lprocstat"], error: STDERR).success?.should be_true
      lines = `#{binary}`.lines.to_h { |line| key, value = line.split(' ', 2); {key, value.to_i64} }
      kp = {
        "SIZE" => FreeBSD::Procstat::KP::SIZE, "WCHAN" => FreeBSD::Procstat::KP::WCHAN, "PID" => FreeBSD::Procstat::KP::PID,
        "PPID" => FreeBSD::Procstat::KP::PPID, "PGID" => FreeBSD::Procstat::KP::PGID, "TPGID" => FreeBSD::Procstat::KP::TPGID,
        "SID" => FreeBSD::Procstat::KP::SID, "UID" => FreeBSD::Procstat::KP::UID, "RUID" => FreeBSD::Procstat::KP::RUID,
        "SVUID" => FreeBSD::Procstat::KP::SVUID, "RGID" => FreeBSD::Procstat::KP::RGID, "SVGID" => FreeBSD::Procstat::KP::SVGID,
        "NGROUPS" => FreeBSD::Procstat::KP::NGROUPS, "GROUPS" => FreeBSD::Procstat::KP::GROUPS, "VSIZE" => FreeBSD::Procstat::KP::VSIZE,
        "RSSIZE" => FreeBSD::Procstat::KP::RSSIZE, "TSIZE" => FreeBSD::Procstat::KP::TSIZE, "DSIZE" => FreeBSD::Procstat::KP::DSIZE,
        "SSIZE" => FreeBSD::Procstat::KP::SSIZE, "PCTCPU" => FreeBSD::Procstat::KP::PCTCPU, "RUNTIME" => FreeBSD::Procstat::KP::RUNTIME,
        "START" => FreeBSD::Procstat::KP::START, "CHILDTIME" => FreeBSD::Procstat::KP::CHILDTIME, "FLAG" => FreeBSD::Procstat::KP::FLAG,
        "STAT" => FreeBSD::Procstat::KP::STAT, "NICE" => FreeBSD::Procstat::KP::NICE, "TDNAME" => FreeBSD::Procstat::KP::TDNAME,
        "WMESG" => FreeBSD::Procstat::KP::WMESG, "LOGIN" => FreeBSD::Procstat::KP::LOGIN, "COMM" => FreeBSD::Procstat::KP::COMM,
        "EMUL" => FreeBSD::Procstat::KP::EMUL, "MORETDNAME" => FreeBSD::Procstat::KP::MORETDNAME, "TDEV" => FreeBSD::Procstat::KP::TDEV,
        "ONCPU" => FreeBSD::Procstat::KP::ONCPU, "LASTCPU" => FreeBSD::Procstat::KP::LASTCPU, "FIBNUM" => FreeBSD::Procstat::KP::FIBNUM,
        "JID" => FreeBSD::Procstat::KP::JID, "NUMTHREADS" => FreeBSD::Procstat::KP::NUMTHREADS, "TID" => FreeBSD::Procstat::KP::TID,
        "PRI" => FreeBSD::Procstat::KP::PRI, "RUSAGE" => FreeBSD::Procstat::KP::RUSAGE, "RUSAGE_CH" => FreeBSD::Procstat::KP::RUSAGE_CH,
      }
      kp.each { |name, value| {name, lines["KP.#{name}"]}.should eq({name, value}) }
      lines["COMMLEN"].should eq(FreeBSD::Procstat::KP::COMMLEN)
      lines["WMESGLEN"].should eq(FreeBSD::Procstat::KP::WMESGLEN)
      lines["LOGNAMELEN"].should eq(FreeBSD::Procstat::KP::LOGNAMELEN)
      lines["TDNAMLEN"].should eq(FreeBSD::Procstat::KP::TDNAMLEN)
      lines["MAXCOMLEN"].should eq(FreeBSD::Procstat::KP::MAXCOMLEN)
      lines["KI_EMULNAMELEN"].should eq(FreeBSD::Procstat::KP::EMULNAMELEN)
      lines["KI_NGROUPS"].should eq(FreeBSD::Procstat::KP::NGROUPS_MAX)
      lines["RUSAGE_SIZE"].should eq(FreeBSD::Procstat::KP::RUSAGE_SIZE)
      lines["PRI.LEVEL"].should eq(1)

      kve = {
        "SIZE" => FreeBSD::Procstat::KVE::SIZE, "TYPE" => FreeBSD::Procstat::KVE::TYPE, "START" => FreeBSD::Procstat::KVE::START,
        "END" => FreeBSD::Procstat::KVE::END, "OFFSET" => FreeBSD::Procstat::KVE::OFFSET, "VN_FILEID" => FreeBSD::Procstat::KVE::VN_FILEID,
        "FLAGS" => FreeBSD::Procstat::KVE::FLAGS, "RESIDENT" => FreeBSD::Procstat::KVE::RESIDENT,
        "PRIVATE_RESIDENT" => FreeBSD::Procstat::KVE::PRIVATE_RESIDENT, "PROTECTION" => FreeBSD::Procstat::KVE::PROTECTION,
        "REF_COUNT" => FreeBSD::Procstat::KVE::REF_COUNT, "SHADOW_COUNT" => FreeBSD::Procstat::KVE::SHADOW_COUNT,
        "VN_TYPE" => FreeBSD::Procstat::KVE::VN_TYPE, "VN_SIZE" => FreeBSD::Procstat::KVE::VN_SIZE,
        "VN_MODE" => FreeBSD::Procstat::KVE::VN_MODE, "PATH" => FreeBSD::Procstat::KVE::PATH,
      }
      kve.each { |name, value| {name, lines["KVE.#{name}"]}.should eq({name, value}) }

      {% if flag?(:freebsd) %}
        lines["Filestat"].should eq(sizeof(LibProcstat::Filestat))
        lines["Filestat.offset"].should eq(offsetof(LibProcstat::Filestat, @offset))
        lines["Filestat.next"].should eq(offsetof(LibProcstat::Filestat, @next))
        lines["Filestat.cap_rights"].should eq(offsetof(LibProcstat::Filestat, @cap_rights))
        lines["Sockstat"].should eq(sizeof(LibProcstat::Sockstat))
        lines["Sockstat.sa_local"].should eq(offsetof(LibProcstat::Sockstat, @sa_local))
        lines["Sockstat.sa_peer"].should eq(offsetof(LibProcstat::Sockstat, @sa_peer))
        lines["Sockstat.dname"].should eq(offsetof(LibProcstat::Sockstat, @dname))
        lines["Sockstat.recvq"].should eq(offsetof(LibProcstat::Sockstat, @recvq))
        lines["Vnstat"].should eq(sizeof(LibProcstat::Vnstat))
        lines["Vnstat.mntdir"].should eq(offsetof(LibProcstat::Vnstat, @mntdir))
        lines["Vnstat.devname"].should eq(offsetof(LibProcstat::Vnstat, @devname))
        lines["Ptsstat"].should eq(sizeof(LibProcstat::Ptsstat))
        lines["Pipestat"].should eq(sizeof(LibProcstat::Pipestat))
        lines["Rlimit"].should eq(sizeof(LibProcstat::Rlimit))
      {% end %}

      lines["KERN_PROC_ALL"].should eq(FreeBSD::Procstat::Sysctl::KERN_PROC_ALL)
      lines["KERN_PROC_PID"].should eq(FreeBSD::Procstat::Sysctl::KERN_PROC_PID)
      lines["KERN_PROC_PGRP"].should eq(FreeBSD::Procstat::Sysctl::KERN_PROC_PGRP)
      lines["KERN_PROC_UID"].should eq(FreeBSD::Procstat::Sysctl::KERN_PROC_UID)
      lines["KERN_PROC_RUID"].should eq(FreeBSD::Procstat::Sysctl::KERN_PROC_RUID)
      lines["KERN_PROC_PROC"].should eq(FreeBSD::Procstat::Sysctl::KERN_PROC_PROC)
      lines["KERN_PROC_RGID"].should eq(FreeBSD::Procstat::Sysctl::KERN_PROC_RGID)
      lines["KERN_PROC_GID"].should eq(FreeBSD::Procstat::Sysctl::KERN_PROC_GID)
      lines["KERN_PROC_INC_THREAD"].should eq(FreeBSD::Procstat::Sysctl::INC_THREAD)
      lines["RLIM_NLIMITS"].should eq(FreeBSD::Procstat::Limit.values.size)
      lines["PS_FST_TYPE_INOTIFY"].should eq(FreeBSD::Procstat::FileType::Inotify.value)
      lines["PS_FST_UFLAG_CTTY"].should eq(FreeBSD::Procstat::FileUsage::Tty.value)
      lines["PS_FST_FFLAG_HASLOCK"].should eq(FreeBSD::Procstat::FileFlags::HasLock.value)
      lines["KVME_TYPE_GUARD"].should eq(FreeBSD::Procstat::MapType::Guard.value)
      lines["KVME_FLAG_USER_WIRED"].should eq(FreeBSD::Procstat::MapFlags::UserWired.value)
    ensure
      FileUtils.rm_rf(dir) if dir
    end
  end
end
