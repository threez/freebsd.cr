# FreeBSD::Services::Mount

Nullfs shares into a jail and the linuxulator mounts, as a privsep service. A
root process (no `cap_enter`: nmount(2) needs root and the file system
namespace) answers a small nvlist API, so the program that manages jails never
needs mount rights itself. It wraps `FreeBSD::Mount` and `FreeBSD::SafeFS`.

```crystal
require "freebsd/services/mount"

policy = FreeBSD::Services::Mount::Policy.new(
  source_prefixes: ["/tank/shares"],            # what a nullfs may expose
  target_prefixes: ["/jails"],                  # where anything may be mounted
  types: %w[nullfs linprocfs linsysfs devfs fdescfs tmpfs],
  max_mounts: 64, noexec: false,                # nosuid is always on
  linux: true, shm_size: "64m")
server = FreeBSD::Services::Mount::Server.new(policy)
```

`Server.new` without a policy denies everything.

## API

| Command | Arguments | Returns | What it does |
| --- | --- | --- | --- |
| `nullfs` | `source`, `target`, `read_only` | `Bool` | Mounts the directory `source` on `target` (nosuid; `nocover`, so never on top of another mount). True when mounted now, false when the same mount was there already |
| `linux` | `root` | `Int32` | Mounts linprocfs, linsysfs, devfs, fdescfs and a tmpfs for `/dev/shm` below `root/compat/linux`, making the directories when missing. Returns how many were mounted now |
| `unmount` | `target` | `Bool` | Unmounts `target` when the service owns it; false when nothing is mounted there |
| `unmount_all` | `under` | `Int32` | Unmounts every owned mount at or below `under`, the deepest first |
| `mounts` | `under` | `Array(Entry)` | The owned mounts at or below `under`: `target`, `type`, `source`, `read_only` |

Errors (benign: they do not spend the edge's error budget): `Denied(reason)`
(`unconfigured`, `nullfs`, `linux`, `occupied`, `not owned`, `untrusted path`,
`symlink or bad path`), `Invalid(reason)` (`source`, `target`, `under`),
`LimitExceeded(limit)` (`mounts`), `Busy(target)`, `Failed(operation)` (details
in the service's log).

## Ownership

Nothing is recorded: a mount belongs to the service when it could have made it.
Its type is one the policy allows, it lies strictly below a target prefix, and a
nullfs also has its source strictly below a source prefix. After a restart the
service therefore still manages the mounts it made before, and never touches a
mount of the host (`/`, `/dev`, a pool) or one made with a source the policy
would refuse. `max_mounts` counts the owned mounts.

## Paths

A path is accepted when it is absolute, made of plain components (letters,
digits and `._+@=,:-`; no `.`, `..`, empty component or trailing slash) and
strictly below a prefix, compared by component (`/jails` does not cover
`/jailsx`). Before mounting, the service walks the source and the target from
`/` through real directories only (a symlink anywhere refuses the request) and
requires every directory above them to belong to root and not be writable by
group or others: whoever could change a parent could redirect the mount
between the check and nmount(2).

See [THREAT.md](THREAT.md).
