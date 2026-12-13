# Entry point for devfs(8) rulesets: which device nodes a devfs mount shows,
# and with which owner, group and mode. Jails use them to see only safe
# devices (`devfs_ruleset`, `mount_devfs`).
#
# Provides:
# - `FreeBSD::Devfs.define { … }` — define a ruleset with the `Rules` DSL
# - `FreeBSD::Devfs.rulesets` / `.ruleset(n)` — `Ruleset#rules`, `#add`,
#   `#delete`, `#clear`, `#apply(to:)`, `#use(on:)`
# - `FreeBSD::Devfs::Rule` — one rule, in devfs(8) syntax too
# - `FreeBSD::Devfs.load_conf` / `.read_conf` / `.parse_conf` — devfs.rules(5)
#
# ```
# require "freebsd/devfs"
#
# set = FreeBSD::Devfs.define(10) do
#   include_ruleset 4 # devfsrules_jail
#   unhide "pf", "bpf*"
#   rule "bpf*", group: "network", mode: 0o660
# end
# set.apply(to: "/jails/web/dev")
# ```
#
# Changing rulesets needs root outside a jail; so does reading them.
module FreeBSD::Devfs
  # True when running on a platform with devfs rulesets (FreeBSD).
  SUPPORTED = {{ flag?(:freebsd) }}
end

require "./devfs/errors"
require "./devfs/lib_devfs"
require "./devfs/rule"
require "./devfs/ruleset"
require "./devfs/conf"
