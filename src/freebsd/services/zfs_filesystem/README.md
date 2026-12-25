# FreeBSD::Services::ZfsFilesystem

ZFS **filesystems as jail roots**, as a privsep service: a root process
(libzfs needs `/dev/zfs` and mounts) clones template snapshots, sets quotas,
takes snapshots and removes filesystems in two steps, for a less trusted
client. It wraps `FreeBSD::ZFS`. Volumes for virtual machines are the
[Zfs](../zfs/README.md) service's; the two do not touch each other's datasets.

```crystal
require "freebsd/services/zfs_filesystem"

policy = FreeBSD::Services::ZfsFilesystem::Policy.new(
  prefix: "tank/jails",         # filesystems are tank/jails/<name>
  templates: "tank/templates",  # only cloned from, never changed
  trash: "tank/trash",          # same pool; may be below the prefix
  name: /[a-z][a-z0-9-]{0,30}/, max_quota: "100G", max_datasets: 500)
server = FreeBSD::Services::ZfsFilesystem::Server.new(policy)
```

`Server.new` without a policy denies everything. The three datasets must exist;
the service does not create them. With `mountpoint=/usr/local/jails` on the
prefix, a clone is mounted where the [Jail](../jail/README.md) service's
`Policy.below("/usr/local/jails")` looks for the jail's root.

## API (`FreeBSD::Services::ZfsFilesystem::Api`)

| Command | Returns | What it does |
| --- | --- | --- |
| `clone(template, name, quota)` | mount point | clones `"base-15@v3"` (below `templates`) with a quota (empty: `max_quota`) and mounts it |
| `set_quota(name, quota)` | `nil` | sets `quota` (snapshots count towards it) |
| `snapshot(name, snapshot)` | `nil` | takes `name@snapshot` |
| `destroy_snapshot(name, snapshot)` | `nil` | destroys it, deferred: one a clone needs goes away with its last clone |
| `promote(name)` | `nil` | `zfs promote`, only when the origin is another filesystem of the service (a template keeps its snapshots) |
| `trash(name)` | name in the trash | unmounts (never forced: `Busy` while a jail runs there), renames to `<trash>/<name>.<time>.<random>`, sets `canmount=noauto` and `freebsd.cr:deleted-at` |
| `purge(trashed)` | `nil` | destroys it with its snapshots; `Busy`, with nothing destroyed, while a clone needs one |
| `list` | `Array(Filesystem)` | the service's filesystems and those in the trash (`deleted_at` not 0), with origin, quota, space and mount point |
| `usage` | `Usage(used, available)` | space of the prefix |

Errors, all `benign`: `Denied` (`unconfigured`, `unmanaged`, `kind`), `Invalid`
(a fixed text), `LimitExceeded` (`quota`, `datasets`), `NotFound`, `Exists`,
`Busy`, `Failed(operation)` (details go to the service's stderr).

The client cannot set any other property, name a mount point, or destroy a
filesystem that is not in the trash. When to purge is the client's decision
(`deleted_at` tells the age).

See [THREAT.md](THREAT.md).
