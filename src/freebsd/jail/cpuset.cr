require "../cpuset"
require "./handle"
require "./spec"

# cpuset bindings for jails (`Spec#cpus`, `Handle#cpuset`). Opt-in: `require "freebsd/jail/cpuset"`.
class FreeBSD::Jail::Spec
  @cpus : Array(Int32)? = nil
  @domains : {Array(Int32), Cpuset::Policy}? = nil

  # Bounds the jail to `cpus` (cpuset(1) `-j`), set right after it is
  # created, before anything runs in it: `cpus "0-3"`, `cpus 2..3`,
  # `cpus [0, 2]`. Its memory domain policy too, with `domains:`.
  def cpus(cpus : Cpuset::CPUs, *, domains : Cpuset::CPUs? = nil,
           policy : Cpuset::Policy = Cpuset::Policy::RoundRobin) : self
    @cpus = Cpuset.list(cpus)
    @domains = domains.try { |list| {Cpuset.list(list), policy} }
    self
  end

  # The CPUs declared with `cpus`, if any.
  def cpu_list : Array(Int32)?
    @cpus
  end

  # Applies `cpus` to the new jail; removes the jail if the kernel refuses.
  private def apply_cpus(handle : Handle) : Nil
    return unless cpus = @cpus
    target = Cpuset.jail(handle.jid)
    target.pin(cpus)
    @domains.try { |(list, policy)| target.set_domains(list, policy) }
  rescue ex
    handle.remove rescue nil
    raise ex
  end

  private def configure(handle : Handle) : Nil
    previous_def
    apply_cpus(handle)
  end
end

class FreeBSD::Jail::Handle
  # This jail as a cpuset target: `jail.cpuset.cpus`, `jail.cpuset.cpus =
  # "0-1"`. See `FreeBSD::Cpuset`.
  def cpuset : Cpuset::Target
    Cpuset.jail(@jid)
  end
end
