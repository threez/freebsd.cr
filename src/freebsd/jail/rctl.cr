require "../rctl"
require "./handle"
require "./spec"

# rctl limits for jails (`Spec#limit`, `Handle#rctl`). Opt-in: `require "freebsd/jail/rctl"`.
class FreeBSD::Jail::Spec
  # The rctl limits declared with `limit` / `limits`.
  getter limits = [] of Rctl::Limit

  # Adds an rctl(8) limit for this jail (see `FreeBSD::Rctl::Limits`):
  # `limit :memoryuse, "512m"`, `limit :readbps, "10m", action: :throttle`.
  def limit(resource : Rctl::Resource, amount : Int | String | Time::Span,
            action : Rctl::Action | Symbol | Signal = Rctl::Action::DENY,
            per : Rctl::Subject::Kind? = nil) : self
    @limits << Rctl::Limit.new(resource, Rctl.amount(amount), Rctl::Action.from(action), per)
    self
  end

  # Adds the rctl(8) limits declared in the block (see
  # `FreeBSD::Rctl::Limits`).
  def limits(&) : self
    limits = Rctl::Limits.new
    with limits yield limits
    @limits.concat(limits.entries)
    self
  end

  # The rctl rules of this spec for jail `name`.
  def rules_for(name : String) : Array(Rctl::Rule)
    subject = Rctl.jail(name)
    @limits.map(&.for(subject))
  end

  private def add_limits : Array(Rctl::Rule)
    return [] of Rctl::Rule if @limits.empty?
    name = self["name"] || raise ArgumentError.new("a jail with rctl limits needs a name")
    Rctl.add(rules_for(name))
  end

  private def remove_limits : Nil
    return if @limits.empty?
    return unless name = self["name"]
    rules_for(name).each { |rule| Rctl.remove(rule) rescue nil }
  end

  private def prepare(undo : Array(Proc(Nil))) : Nil
    rules = add_limits
    undo << -> { rules.each { |rule| Rctl.remove(rule) rescue nil } }
    previous_def
  end

  private def release : Nil
    previous_def
    remove_limits
  end

  # :nodoc:
  def extras? : Bool
    previous_def || !@limits.empty?
  end

  # :nodoc:
  def update_extras(handle : Handle) : Nil
    previous_def
    Rctl.add(rules_for(handle.name)) unless @limits.empty?
  end
end

class FreeBSD::Jail::Handle
  # This jail as an rctl subject: its resource usage (`rctl.usage`), its
  # rules (`rctl.rules`) and limits (`rctl.limit { ... }`, `rctl.unlimit`).
  # See `FreeBSD::Rctl`.
  def rctl : Rctl::Subject
    Rctl.jail(name)
  end
end
