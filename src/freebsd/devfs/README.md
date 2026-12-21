# FreeBSD::Devfs

devfs(8) rulesets: which device nodes a devfs mount shows, and with which
owner, group and mode. They are how a jail gets a `/dev` with only safe
devices. Built on the devfs rule ioctls (`DEVFSIO_*`), sent to a devfs mount
point.

```crystal
require "freebsd/devfs"
```

> **Platform:** FreeBSD only; elsewhere every call raises
> `FreeBSD::Devfs::UnsupportedPlatformError`. The rule ioctls, reads
> included, need root outside a jail (`PermissionError`).

## Quick start

```crystal
set = FreeBSD::Devfs.define(10) do   # replaces ruleset 10's rules
  include_ruleset 4                   # devfsrules_jail
  unhide "pf", "bpf*"
  rule "bpf*", group: "network", mode: 0o660
  hide type: :disk
end

set.rules.map(&.to_s)  # => ["100 include 4", "200 path pf unhide", ...]
FreeBSD::Mount.devfs("/jails/web/dev", ruleset: 10)  # mount filtered by it
set.apply(to: "/jails/web/dev")      # or apply it to an existing mount
set.clear                            # delete its rules

FreeBSD::Devfs.define { hide; unhide "null" }  # first free number from 1000
FreeBSD::Devfs.rulesets              # => [ruleset 1, ruleset 2, ...]
```

## Rules

A `Devfs::Rule` has conditions and actions; rules of a ruleset apply in
ascending rule number (0: next free, the kernel counts in steps of 100).

| Rules DSL | `Rule.new` | devfs(8) |
| --- | --- | --- |
| `hide "pattern"` / `hide` (all) | `Rule.new("pattern", hide: true)` | `path pattern hide` |
| `unhide "a", "b*"` | `Rule.new("a", unhide: true)` | `path a unhide` |
| `hide type: :disk` | `Rule.new(type: :disk, hide: true)` | `type disk hide` |
| `rule "tun*", user: "root", group: "network", mode: 0o660` | the same | `path tun* user root group network mode 660` |
| `include_ruleset 4` | `Rule.including(4)` | `include 4` |
| `rule "path 'usb/*' unhide"` | `Rule.parse(...)` | as written |

Patterns are fnmatch(3) patterns on the path below the mount (`pts/*`).
Device types are `:disk`, `:mem`, `:tape` and `:tty`. Users and groups may
be names or ids.

`Ruleset` has `#rules`, `#add(rule)` / `#add { … }` (returns the rules with
their numbers), `#delete(number)`, `#clear`, `#replace(rules)` (rules are
validated first and the old ones are put back on failure, but it is **not
atomic**: the ruleset is empty for a moment, and `RestoreError` means it
stayed incomplete; define rulesets before the jails that use them start), `#exists?`, `#apply(to: mount)` (apply once, `applyset`) and
`#use(on: mount)` (make it the mount's ruleset). `Devfs.apply(rule, to:)`
applies a single rule without storing it.

## devfs.rules

`Devfs.load_conf` loads devfs.rules(5) files like rc.d/devfs:
`[name=number]` sections of devfs(8) `add` lines, where `$name` refers to a
ruleset defined earlier (in the same or an earlier file).

```crystal
FreeBSD::Devfs.read_conf      # parse /etc/defaults/devfs.rules and /etc/devfs.rules
FreeBSD::Devfs.load_conf      # define every ruleset in them
FreeBSD::Devfs.parse_conf(<<-RULES)
  [web_jail=100]
  add include $devfsrules_jail
  add path 'bpf*' unhide
  RULES
```

## Jails

`devfs_rules { … }` in a jail spec defines the jail's own ruleset before
the jail is created (with the number given, or the first free one from
1000), sets it as the jail's `devfs_ruleset`, and `mount_devfs` uses it.
An ephemeral jail deletes it again; for a persistent jail call
`spec.teardown` after removing it (it also unmounts and removes rctl
limits).

```crystal
spec = FreeBSD::Jail.spec("web") do
  path "/jails/web"
  devfs_rules do
    include_ruleset 4
    unhide "pf"
  end
  mount_devfs                      # /jails/web/dev with that ruleset
end
FreeBSD::Jail.with(spec) { |jail| jail.run("pfctl", ["-s", "info"]) }
```

`mount_devfs` without `devfs_rules` uses the `devfs_ruleset` parameter, or
4 (`devfsrules_jail`), like jail(8); `ruleset: 0` mounts it unfiltered.

## Not covered

- devfs(8) `rule show` name lookup (users and groups print as ids).
- The `devfs link` (symlinks in a devfs mount) command.

## Security

Threats considered, the controls in place and the review findings for this module: [THREAT.md](THREAT.md).
