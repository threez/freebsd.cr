# be: security notes

Part of the library-wide [threat model and review](../../../THREAT.md), which has the threat model, the shared controls (`SafeFS`, `AtomicFile`, fail-closed defaults) and the index of all findings. Usage is in the [README](README.md).

## Summary

1 findings: 1 fixed.

| ID | Severity | Status | Finding |
|---|---|---|---|
| FS-9 | low | fixed | BE: only `create` validates names; `snapshot_path` and `import` accept arbitrary datasets/streams |

## Also affected

Findings recorded under another module that touch this one:

- FS-8 (low, fixed): Embedded NUL bytes silently truncate strings passed to C (see [THREAT.md](../../../THREAT.md))
- FS-13 (info, partly-fixed): libzfs/libbe handles are released by GC finalizers without the lock (see [src/freebsd/zfs/THREAT.md](../zfs/THREAT.md))

## Controls already in place

- src/freebsd/be/api.cr:114-117 `BE.valid_name?`: ASCII alnum plus `-_.` only, rejects `.`/`..`, max 255 bytes
- src/freebsd/be/api.cr:276 `Handle#create` rejects an invalid name before libbe is called (prevents `/` nested datasets)
- src/freebsd/be/api.cr:387 `Handle#valid_name?` adds libbe's own `be_validate_name`
- src/freebsd/be/api.cr:247,318,405 output buffers are `MAXPATHLEN + 1` zeroed bytes, so the C strings read back are always terminated
- src/freebsd/be/api.cr:396 every libbe call goes through `live`, which raises on a closed handle (no use after `libbe_close`)
- src/freebsd/be/api.cr:156-158 `libbe_init` NULL result is turned into `NoPoolError`; `libbe_print_on_error(false)` stops libbe printing to stderr

## Findings

### FS-9 BE: only `create` validates names; `snapshot_path` and `import` accept arbitrary datasets/streams
- Severity: low
- Status: fixed
- Where: src/freebsd/be/api.cr:246-250,301,316-326,353-354,361-367 (no `BE.valid_name?`), :411-413 (`snapshot_path`), :270-292 (`from:`), :375-377 (`import`)
- Class: filesystem / parsing untrusted input
- Attacker / precondition: a root caller that passes untrusted BE names, or an untrusted `export` stream to `import`.
- Impact: `activate`, `destroy`, `mount`, `rename`, `snapshot`, `deactivate` pass the caller's string to libbe unchecked (libbe validates some of them itself; not all verified here), so names with `/` or `@` can address datasets below the root. `snapshot_path` uses any argument that contains `/` as a full dataset path (api.cr:412), so `create(snapshot: "other/pool/ds@x")` clones a dataset outside the BE root. `be_import` receives an arbitrary stream (zfs recv semantics, see FS-3) and I could not verify whether libbe masks `mountpoint`/`canmount` of the received data. `with_mounted` always unmounts with `force: true` in `ensure` (api.cr:335), which can break processes that still use the mounted BE (for example a jail the caller started), and an exception from `unmount` replaces the block's exception.
- Evidence: see lines above.
- Fix: call `BE.valid_name?` (and for snapshots a `name@snap` check) in every public method that takes a BE name; reject `/` in `snapshot:` unless a `root:` is opted in; document that `import` must only get trusted streams; do not use `force` unless the block failed to release the mount.
- Control: `BE.check_name!` (the existing `valid_name?` charset) is called in activate, deactivate, mount, unmount, rename (both), destroy, export, import, snapshots, snapshot, create `from:`; `exists?` returns false for an invalid name. `BE.check_snapshot_ref!` limits `create(snapshot:)`/`from: "x@y"` to `name@snap` (both parts checked) or a full path directly below the BE root (`<root>/name@snap`); other datasets and `..` are refused with `InvalidNameError`. `with_mounted` now does a normal unmount and raises on failure; it forces only when the block raised (and then ignores the unmount failure so the block's exception is kept); `force_unmount: true` restores the old behaviour (src/freebsd/be/api.cr).
- Test: spec/be/be_spec.cr "refuses names and snapshot references that leave the BE root".
- Residual risk / behaviour change: Import caveat accepted. `with_mounted` no longer force-unmounts after a successful block (a busy mount now raises). `import` still applies a stream like `zfs receive`; it is documented to be for own streams only; libbe's mountpoint handling was not verified. `snapshot:` with a path outside the BE root now raises (was silently accepted).
