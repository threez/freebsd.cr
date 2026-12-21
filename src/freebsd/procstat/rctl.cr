require "../procstat"
require "../rctl"

# Bridge between `FreeBSD::Procstat` and `FreeBSD::Rctl`: `Process#rctl`.
# Only there after `require "freebsd/procstat/rctl"` (or `freebsd/jail/all`);
# `freebsd/procstat` alone does not load rctl.
struct FreeBSD::Procstat::Process
  # Its rctl(8) subject, for limits and racct usage (`Rctl.process`).
  def rctl : Rctl::Subject
    Rctl.process(pid)
  end
end
