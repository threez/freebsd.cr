require "../mac"
require "./spec"

# mac_do for the jail spec. Opt-in: `require "freebsd/jail/mac"`.
class FreeBSD::Jail::Spec
  # mac_do(4) credential rules for the jail's processes (`mac.do.rules`,
  # which implies `mac.do=new`): a rule string (`"uid=1001>uid=0"`,
  # several separated by `;`) or `FreeBSD::MAC::Do::Rule`s. Validated
  # here; the jail parameter needs the mac_do module.
  #
  # ```
  # mac_do "uid=1001>uid=0"
  # mac_do FreeBSD::MAC::Do.build { allow gid: "wheel", to: "uid=0" }
  # ```
  def mac_do(rules : String | Enumerable(MAC::Do::Rule)) : self
    text = rules.is_a?(String) ? MAC::Do.format(MAC::Do.parse(rules)) : MAC::Do.format(rules)
    set("mac.do.rules", text)
  end

  # mac_do mode: `:new` (own rules), `:inherit` (the parent's) or
  # `:disable`.
  def mac_do(mode : Sys) : self
    set("mac.do", Jail.param_value(mode))
  end
end
