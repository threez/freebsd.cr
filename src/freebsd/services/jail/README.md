# FreeBSD::Services::Jail

A privileged service that **creates, runs and removes jails from a typed
record**: a root process that answers a small nvlist API, so the daemon that
hosts jails never calls `jail_set(2)`, `jail_attach(2)`, `nmount(2)` or `rctl`
itself. It builds the jail from `FreeBSD::Jail::Spec` (parameters, devfs
mount, cpuset, rctl limits, vnet interface) and supervises it like the
[bhyve](../bhyve/README.md) service supervises guests. The jail's files come
from [Files](../files/README.md), [Accounts](../accounts/README.md), the
epair from [Switch](../switch/README.md) and the packages from
[Pkg](../pkg/README.md); this service only owns the jail itself.

```crystal
require "freebsd/services/jail"

policy = FreeBSD::Services::Jail::Policy.new(
  name: /[a-z][a-z0-9-]{0,30}/,
  root: FreeBSD::Services::Jail::Policy.below("/usr/local/jails"), # <prefix>/<name>; never the client's
  hostname: /[a-z0-9.\-]{1,100}/,
  owner: "hosting",                      # meta.owner on every jail the service creates
  interface_description_prefix: "hosting:", # the epair b side's description is "<prefix><name>"
  cpus: (0..7).to_a, memory_max: "8G", processes_max: 2000, max_jails: 100,
  params: {"allow.mlock" => /true|false/, "securelevel" => /[0-3]/})
server = FreeBSD::Services::Jail::Server.new(policy)
```

`Server.new` without a policy denies everything (no root, no owner, no jails).

## API (`FreeBSD::Services::Jail::Api`)

| Command | Arguments | Returns | What it does |
| --- | --- | --- | --- |
| `create` | `Config(name, hostname, interface, cpus, memory, processes, params)` | `nil` | creates the persistent jail with its devfs mount, limits and epair; runs nothing |
| `start` | `name` | `nil` | runs the fixed `/bin/sh /etc/rc` in the jail and waits for it |
| `stop` | `name`, `timeout_seconds` | `nil` | runs the fixed `/bin/sh /etc/rc.shutdown jail` (at most the timeout; 0 skips it), then removes the jail and what was set up for it |
| `remove` | `name` | `nil` | removes the jail at once; nothing for a jail that does not exist |
| `running` | none | `Array(Running(name, jid))` | the jails of the service, including adopted ones |
| `usage` | `name` | `Usage(memory, processes, cpu_percent)` | rctl usage |

Event `stopped(name, reason)`: the jail is gone (`removed` by the service,
`vanished` when something else removed it).

Event `limit(name, resource, amount)`: the jail went above its `"memory"` limit, or
started its last allowed process (`"processes"`); *amount* is the limit. At most one per jail and
resource every 10 seconds. The kernel kills nothing for these limits (memory above it is
paged out, a further fork fails), so restarting the jail is the client's decision. It comes from
rctl's `devctl` action through devd(8): without devd there are no `limit` events, and
`usage` still tells.

Declared errors: `Invalid(reason)` (readable and specific: the request breaks
the policy, the jail is not ours, the root is not usable) and `Failed(operation)`;
both are `benign`, details go to the service's stderr.

**No call runs a command the client chose.** `start` and `stop` run two fixed
commands of the jail's own `/etc`; what they do is the jail's content, which
the other services install.

## What the client controls and what it does not

| Client | Service (policy) |
| --- | --- |
| name (pattern), host name (pattern) | the root path `<prefix>/<name>`, devfs mount and ruleset, `enforce_statfs`, `children.max=0`, `persist`, `meta.owner` |
| epair b side (must be described for this jail) | `vnet`, moving the interface into the jail |
| CPUs (subset of the policy's), memory, processes (up to the maximum) | rctl `memoryuse` and `maxproc` limits, cpuset |
| extra parameters, each name and value on the allow-list | everything else (securelevel, `allow.*`, `ip4`, mounts, ...) |

Jail parameters that are fixed by the service cannot be listed as allowed.

## Ownership and restarts

Every jail the service creates has `meta.owner` set to the policy's *owner*.
The service only starts, stops, removes or measures jails that carry it and
whose name matches the pattern; others are `Invalid("no such jail")`. Jails are
persistent and outlive the client and the service: a restarted `Server` adopts
the jails that carry the mark and reports when one disappears. A jail that is
removed behind the service's back is cleaned up (devfs unmounted, rctl rules
removed) and reported as `vanished`.

## Requirements

- The jail root and every directory above it must be root-owned and not
  group/world-writable (the `TrustedRoot` check of Files and Accounts), with a `dev`
  directory; the service never creates it (use
  [ZfsFilesystem](../zfs_filesystem/README.md) and Files).
- `kern.racct.enable=1` for the rctl limits (as for the bhyve service), devd for the `limit` events.
- The epair is created and described by `Services::Switch`.
- Run with `-D without_mt` (`jail_attach` forks).

See [THREAT.md](THREAT.md).
