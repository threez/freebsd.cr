# services/zfs: security notes

Part of the library-wide [threat model and review](../../../../THREAT.md), which has the threat model and the shared controls. Usage is in the [README](README.md).

## Summary

6 findings: 3 mitigated, 3 open (residual risks). Not run against a real pool here (no root, no ZFS): the libzfs paths are covered by `spec/services/zfs/server_root_spec.cr`, which only a root run on FreeBSD executes.

| ID | Severity | Status | Finding |
|---|---|---|---|
| SZ-1 | medium | mitigated | A client chooses dataset names that reach outside the allowed prefix |
| SZ-2 | medium | mitigated | A client destroys or resizes datasets it did not create |
| SZ-3 | low | open | Sparse volumes can overcommit the pool (count times size) |
| SZ-4 | low | open | An image descriptor that never ends holds the request and the lock |
| SZ-5 | low | open | The limits are per process, not per pool |
| SZ-6 | info | mitigated | libzfs messages name datasets outside the prefix |

## Controls already in place

- `policy.cr` `Policy.dataset_name?` allow-lists the characters of every component (`[A-Za-z0-9_.:-]`, first character letter, digit or `_`), rejects empty components, `.`, `..`, `@`, `#`, `%`, spaces, NUL and names over 200 bytes. This runs before libzfs; libzfs's own `zfs_name_valid` is not relied on.
- `policy.cr` `Policy#below?` compares whole path components (`prefix + "/"`), so `tank/vmx` is not below `tank/vm`, and the prefix itself is not accepted (a client cannot name the container).
- `policy.cr` the default `Policy.new` has no prefix, no operations and zero limits: every rpc raises `Denied`.
- `handler.cr` every rpc calls `Policy` first; a denial never reaches libzfs (shown by `server_spec.cr`, which runs without a pool).
- `handler.cr` `destroy`, `grow`, `snapshot` and `clone` need the local user property `freebsd.cr:managed=zfs-service` on the volume; `clone` also needs `freebsd.cr:template`. Only volumes are opened (`Denied("kind")` for filesystems).
- `handler.cr` the service never mounts, sends, receives or renames; `destroy` fails with `Busy` while clones exist (it never calls `release_dependents`). Rollback (always with the newer snapshots destroyed), promote and deferred destroy exist only behind their own `Policy::Op`, on managed volumes below the prefix (a promote also needs a managed origin volume below the prefix); `Adopt` lets its caller mark any volume below the prefix as managed and is off in every preset.
- `handler.cr` the image descriptor is read through `IO::Sized` (at most the volume size) and must be a file, pipe or socket; the zvol device is opened by the service from the validated name.
- `handler.cr` mutating requests are serialised by a mutex so the dataset-count check and the create are not interleaved.
- `handler.cr` libzfs errors are mapped to the declared errors; the message goes to stderr only.
- `api.cr` the refusals a client can cause (`Denied`, `LimitExceeded`, `NotFound`, `Exists`, `Busy`) are `benign: true`: they do not spend the edge's `error_budget`/`error_rate` (privsep THREAT SVC-7), so the edge's `rate` and `max_in_flight` are the bound on probing. `Invalid` and `Failed` still count. Lists and maps are typed `Array`/`Hash` values (no text format to parse in either direction).

## Findings

### SZ-1 A client chooses dataset names that reach outside the allowed prefix
- Severity: medium
- Status: mitigated
- Where: src/freebsd/services/zfs/policy.cr (`dataset_name?`, `below?`, `split_snapshot!`, `listing_root!`)
- Class: authorization / path traversal in a name space
- Attacker / precondition: the (less trusted) client of the service.
- Impact: with a name like `tank/vm/../../root`, `tank/vm@x`, a bookmark or an embedded NUL the client could operate on datasets outside `prefix`, as root.
- Control: component allow-list, strict-below check, one `@` at most for snapshots, no `#`.
- Test: spec/services/zfs/policy_spec.cr ("refuses .. escapes, snapshots, bookmarks and NUL tricks", "refuses the prefix itself, siblings, parents"), server_spec.cr ("denies names outside the prefix and escapes before it touches libzfs").
- Residual risk: the prefix is a dataset name: a dataset below it can have a `mountpoint` or children created by an administrator that the client can see in `list`; clients cannot change them (unmanaged).

### SZ-2 A client destroys or resizes datasets it did not create
- Severity: medium
- Status: mitigated
- Where: src/freebsd/services/zfs/handler.cr (`managed_volume`, `managed?`)
- Class: authorization
- Attacker / precondition: the client, with an administrator's datasets under the same prefix.
- Impact: `destroy` or `grow` of a foreign volume, `snapshot` of one (consumes space), `clone` of a foreign volume.
- Control: the local property `freebsd.cr:managed=zfs-service`, set when the service creates a dataset; a property that is only inherited or received does not count (`Property#local?`).
- Test: spec/services/zfs/server_root_spec.cr ("refuses to shrink, to exceed the limits and to touch datasets it did not create"), root only.
- Residual risk: the marker is the trust anchor. Anyone who can run `zfs set freebsd.cr:managed=zfs-service` (root, or a delegated user) can mark a dataset as managed. Snapshots of a managed volume that an administrator made are destroyable through the service (the check is on the volume, not on each snapshot).

### SZ-3 Sparse volumes can overcommit the pool (count times size)
- Severity: low
- Status: open
- Where: src/freebsd/services/zfs/handler.cr (`make_template`, `clone`), `Template.create` (sparse by default)
- Class: resource exhaustion
- Attacker / precondition: a client allowed to create templates and clones.
- Impact: `max_datasets * max_volume_size` can exceed the pool's free space; writes to the volumes then fail with ENOSPC for every user of the pool.
- Fix: choose `max_datasets` and `max_volume_size` so that their product fits the pool, or set a `refquota` on the prefix dataset (the service does not set quotas).
- Residual risk: not enforced by the service; the limits bound size per volume and count, not the total.

### SZ-4 An image descriptor that never ends holds the request and the lock
- Severity: low
- Status: open
- Where: src/freebsd/services/zfs/handler.cr (`fill`, `@lock`)
- Class: denial of service
- Attacker / precondition: a client that passes the read end of a pipe it never writes to or closes.
- Impact: `IO.copy` blocks in that fiber; the mutex is held, so other mutating requests wait. The client-side timeout (30 minutes) does not stop the server.
- Fix: a read deadline on the descriptor, or filling outside the lock. Not implemented.
- Residual risk: the edge `Guard` limits concurrent calls (default 64 in flight) but not their duration.

### SZ-5 The limits are per process, not per pool
- Severity: low
- Status: open
- Where: src/freebsd/services/zfs/handler.cr (`count_below`, `@lock`)
- Class: race / configuration
- Attacker / precondition: two service processes with the same prefix, or an administrator creating datasets at the same time.
- Impact: the dataset count is read, then the create runs; another actor can slip in between and the limit is exceeded by a small amount.
- Residual risk: run one service per prefix.

### SZ-6 libzfs messages name datasets outside the prefix
- Severity: info
- Status: mitigated
- Where: src/freebsd/services/zfs/handler.cr (`guarded`)
- Class: information disclosure
- Impact: libzfs error text can name pools, paths and properties.
- Control: errors cross the wire as declared classes with fixed fields; the message is logged on the service's stderr. `list` and `dependents` filter to names at or below the prefix (clone names outside it are dropped).
- Residual risk: `NotFound(name)` and `Exists(name)` echo the name the client sent, which the client already knows.
