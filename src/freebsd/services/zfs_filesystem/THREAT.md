# services/zfs_filesystem: security notes

Part of the library-wide [threat model and review](../../../../THREAT.md). Usage is in the [README](README.md).

## Threat

The client is a less trusted process (a jail manager) that asks a root process to create, change and destroy ZFS filesystems. With free names or properties it could destroy or rename the host's datasets, mount over host directories (`mountpoint`), change templates other jails are made from, or fill the pool.

## Controls

- Default deny: without a prefix every command is `Denied("unconfigured")`.
- A filesystem is named by one component that matches the policy's pattern entirely; the dataset is always `<prefix>/<name>`. Template names are checked component by component below `templates`; `..`, `@`, `#`, empty components and control characters are refused. `purge` takes only names of the form the service makes in the trash.
- The policy refuses a prefix, template and trash dataset that overlap, except for a trash below the prefix, which then cannot be named as a filesystem.
- The only properties the service sets are `quota` (bounded by `max_quota`), `canmount=noauto` in the trash and its two markers; none is the client's to name. The mount point is inherited from the prefix.
- Everything but `clone` needs the local property `freebsd.cr:managed=zfs-filesystem-service` on the filesystem (and on the snapshot for `destroy_snapshot`); an inherited value does not count.
- Templates are never changed: a promote whose origin is not below the prefix or in the trash is refused, since it would move the template's snapshots away.
- Destroying takes two steps: `trash` never forces an unmount, so a running jail keeps its root, and `purge` works in the trash only and looks for clones before it destroys anything.
- `max_datasets` counts filesystems and snapshots, those in the trash too, under the lock that serialises all changes.
- libzfs messages, which name other datasets, only go to the log.

## Findings

| ID | Severity | Status | Finding |
|---|---|---|---|
| ZF-1 | low | accepted | Any template snapshot may be cloned |
| ZF-2 | low | accepted | Quotas can add up to more than the pool |
| ZF-3 | low | accepted | A clone keeps the setuid files and devices settings of its template and prefix |

### ZF-1 Any template snapshot may be cloned
- Severity: low
- Status: accepted
- Impact: the client can read, through a jail, every dataset below `templates` that has a snapshot.
- Residual risk: put nothing secret below `templates`.

### ZF-2 Quotas can add up to more than the pool
- Severity: low
- Status: accepted
- Impact: `max_datasets` times `max_quota` may exceed the pool; a full pool stops writes for every dataset in it.
- Residual risk: set a `quota` on the prefix dataset (its parent for the trash) as the hard bound.

### ZF-3 A clone keeps the setuid files and devices settings of its template and prefix
- Severity: low
- Status: accepted
- Impact: a jail root needs setuid programs, so the service does not set `setuid=off`; a host user who can reach the mount point could run a setuid program the jail's root put there.
- Residual risk: keep the directory above the jail roots closed to users (mode 0700 or 0710).
