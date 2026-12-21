require "../procstat"
require "./handle"

class FreeBSD::Jail::Handle
  # The processes running in this jail (`ps -J`). See
  # `FreeBSD::Procstat`. Opt-in: `require "freebsd/jail/procstat"`.
  def processes : Array(Procstat::Process)
    Procstat.processes(jail: @jid)
  end
end
