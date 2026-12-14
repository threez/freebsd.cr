# Entry point for rctl(8) resource limits on top of RACCT resource
# accounting, through the rctl(2) system calls in libc.
#
# Provides:
# - `FreeBSD::Rctl.process` / `.user` / `.loginclass` / `.jail` — subjects
# - `Subject#limit { ... }` — the limit DSL (`Limits`), `#unlimit`
# - `Subject#usage` / `Rctl.usage` — what a subject uses right now
# - `Rctl.rules` / `.add` / `.remove` / `.limits` — the rule database
# - `Rctl.load_conf` / `.parse_conf` / `.to_conf` — rctl.conf(5)
# - `Rctl.settings` / `.configure` — the `kern.racct.*` sysctls
#
# The kernel must have accounting switched on (`kern.racct.enable=1` in
# /boot/loader.conf, then reboot; check with `Rctl.enabled?`), and every
# call, reads included, needs root outside a jail.
#
# ```
# require "freebsd/rctl"
#
# web = FreeBSD::Rctl.jail("web")
# web.limit do
#   memoryuse "512m"
#   maxproc 100
#   pcpu 50
#   writebps "20m", action: :throttle
# end
# web.usage[:memoryuse] # => 182059008
# web.unlimit
# ```
module FreeBSD::Rctl
  # True when running on a platform with rctl(2) (FreeBSD).
  SUPPORTED = {{ flag?(:freebsd) }}
end

require "./sysctl"
require "./rctl/errors"
require "./rctl/lib_rctl"
require "./rctl/resource"
require "./rctl/subject"
require "./rctl/rule"
require "./rctl/api"
require "./rctl/settings"
require "./rctl/conf"
