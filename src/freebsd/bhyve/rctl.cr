require "../rctl"
require "./spec"
require "./guest"

# rctl limits for bhyve guests (`Spec#limit`, `Guest#rctl`). Opt-in: `require "freebsd/bhyve/rctl"`.
class FreeBSD::Bhyve::Spec
  # rctl(8) limits for the bhyve process (`limit` / `limits`).
  getter limits = [] of Rctl::Limit

  # Adds an rctl(8) limit for the bhyve process, applied as soon as it
  # runs and gone when it exits (see `FreeBSD::Rctl`): `limit :pcpu, 200`
  # caps the guest at two host cores, `limit :writebps, "50m", action:
  # :throttle` its disk writes.
  def limit(resource : Rctl::Resource, amount : Int | String | Time::Span,
            action : Rctl::Action | Symbol | Signal = Rctl::Action::DENY,
            per : Rctl::Subject::Kind? = nil) : Nil
    @limits << Rctl::Limit.new(resource, Rctl.amount(amount), Rctl::Action.from(action), per)
  end

  # Adds the rctl(8) limits declared in the block (see
  # `FreeBSD::Rctl::Limits`).
  def limits(&) : Nil
    limits = Rctl::Limits.new
    with limits yield limits
    @limits.concat(limits.entries)
  end
end

class FreeBSD::Bhyve::Guest
  # Adds the spec's rctl limits for the bhyve process; kills it if the
  # kernel refuses one.
  protected def apply_limits : Nil
    return if @spec.limits.empty?
    Rctl.add(@spec.limits.map(&.for(rctl)))
  rescue ex
    destroy rescue nil
    raise ex
  end

  # The bhyve process as an rctl subject: what the guest uses on the host
  # (`rctl.usage[:memoryuse]`, `[:pcpu]`) and its limits. See
  # `FreeBSD::Rctl`.
  def rctl : Rctl::Subject
    Rctl.process(pid)
  end
end
