# Entry point for process control (procctl(2)): the reaper, parent-death
# signals, no-new-privileges, ASLR, stack gaps, capability-violation traps,
# tracing and a few more per-process security controls.
#
# Provides:
# - `FreeBSD::Procctl.pdeathsig` / `.pdeathsig=` — signal on parent exit
# - `FreeBSD::Procctl.no_new_privs!` / `.no_new_privs?` — ignore setuid/setgid
# - `FreeBSD::Procctl.aslr` / `.aslr=`, `.stackgap` / `.stackgap=`,
#   `.trapcap` / `.trapcap=`, `.trace` / `.trace_status`, `.protmax`,
#   `.wxmap`, `.logsigexit` — per process (or process group) controls
# - `FreeBSD::Procctl::Reaper` — `acquire`, `release`, `status`, `pids`,
#   `kill`, and `Reaper.supervise` for init-style cleanup of descendants
#
# ```
# require "freebsd/procctl"
#
# FreeBSD::Procctl.pdeathsig = Signal::TERM # die with the parent
# FreeBSD::Procctl.no_new_privs!            # setuid binaries lose their bits
#
# FreeBSD::Procctl::Reaper.supervise do |reaper|
#   # every descendant, however deeply double-forked, is reaped on exit
#   Process.new("/usr/sbin/daemon", ["-f", "sleep", "100"])
# end
# ```
module FreeBSD::Procctl
  # True when running on a platform with procctl(2) (FreeBSD).
  SUPPORTED = {{ flag?(:freebsd) }}
end

require "./procctl/errors"
require "./procctl/lib_procctl"
require "./procctl/api"
require "./procctl/reaper"
