# zfs: security notes

Part of the library-wide [threat model and review](../../../THREAT.md), which has the threat model, the shared controls (`SafeFS`, `AtomicFile`, fail-closed defaults) and the index of all findings. Usage is in the [README](README.md).

## Summary

5 findings: 3 fixed, 2 partly-fixed.

| ID | Severity | Status | Finding |
|---|---|---|---|
| FS-3 | medium | fixed | ZFS.receive mounts what an untrusted send stream says (default `mount: true`), with stream properties applied |
| FS-4 | medium | fixed | Pool.import (and importable) trust pool metadata from disks and mount by default |
| FS-5 | low | partly-fixed | Pool.create skips the in-use / mounted-device checks that zpool(8) performs |
| FS-11 | info | fixed | Pool::features walks a global table one entry past its end |
| FS-13 | info | partly-fixed | libzfs/libbe handles are released by GC finalizers without the lock |

## Also affected

Findings recorded under another module that touch this one:

- FS-8 (low, fixed): Embedded NUL bytes silently truncate strings passed to C (see [THREAT.md](../../../THREAT.md))
- FS-12 (info, fixed): Kernel/library-supplied counts and nested nvlists are trusted without limits (see [src/freebsd/acl/THREAT.md](../acl/THREAT.md))

## Controls already in place

- src/freebsd/zfs/library.cr:4-13 one process-wide reentrant mutex around every libzfs call (libzfs handles are not thread safe)
- src/freebsd/zfs/library.cr:24-27,35-37 refuses to initialise libzfs when `vfs.zfs.version.ioctl` is unknown (libzfs_core would `errx` and kill the process)
- src/freebsd/zfs/lib_zfs.cr:202-238 `Sendflags`, `Recvflags` and the rename flags layout were compared with /usr/include/libzfs.h on FreeBSD 15.2: `boolean_t` members are plain ints, `renameflags_t` is one int of bit-fields; they match
- src/freebsd/zfs/types.cr:209 `ZFS.valid_name?` rejects an embedded NUL and then asks `zfs_name_valid`
- src/freebsd/zfs/api.cr:35-45 `blocking` clears and restores `O_NONBLOCK` around send/receive (`ensure`)
- src/freebsd/zfs/api.cr:119-130 and snapshot.cr:44-50, pool_spec.cr:253-263, bookmark.cr:131-151 nvlists are freed in `ensure`
- src/freebsd/zfs/dataset.cr:44 and pool.cr:21 closed handles raise instead of being dereferenced; dataset.cr:342-349 and pool.cr:313-320 `close` is idempotent
- src/freebsd/zfs/dataset.cr:317-329 non-recursive `destroy` of a dataset with children or snapshots raises `BusyError`
- src/freebsd/zfs/dataset.cr:489-500 `rollback` checks that the snapshot belongs to the dataset and refuses to destroy newer snapshots unless `destroy_newer: true`
- src/freebsd/zfs/dataset.cr:712-714 `grow_to` refuses to shrink a volume (data loss); template.cr:124-127 clone refuses a size below the template
- src/freebsd/zfs/template.cr:6 negative sizes rejected; template.cr:68-74,136-141 a half-made volume or clone is destroyed again on failure
- src/freebsd/zfs/program.cr:18-20,47-48 channel programs always run with an instruction limit (10M) and memory limit (10 MiB); `sync: false` gives a read-only run
- src/freebsd/zfs/bookmark.cr:58 bookmark names must contain `#`
- src/freebsd/zfs/events.cr:74 `/dev/zfs` is opened `O_RDWR | O_CLOEXEC`; events.cr:144-151 `close` is idempotent
- src/freebsd/zfs/features.cr:60-62 an invalid `compatibility` value raises (does not create the pool with the wrong feature set)
- src/freebsd/zfs/pool_spec.cr:67-68,176,193 raidz parity/device counts, mirror size and "at least one vdev" are checked before `zpool_create`
- src/freebsd/zfs/pool.cr:290,304 pool export/destroy first disables (unmounts) datasets

## Findings

### FS-3 ZFS.receive mounts what an untrusted send stream says (default `mount: true`), with stream properties applied
- Severity: medium
- Status: fixed
- Where: src/freebsd/zfs/api.cr:176-199 (esp. :183 `nomount = mount ? 0 : 1`); README claims at src/freebsd/zfs/README.md:170-185
- Class: filesystem / privilege (untrusted input applied by a privileged caller)
- Attacker / precondition: whoever produces the stream that a root caller passes to `ZFS.receive` (a backup from another host, a download, a tenant's replication stream). A stream made with `zfs send -p/-R` carries properties (`mountpoint`, `setuid`, `devices`, `canmount`, `jailed`, ...).
- Impact: `zfs_receive` is called with no property exclusions and `nomount = 0` by default. libzfs applies the received properties and then mounts the received filesystem at the received `mountpoint` (zfs(8) does the same unless `-u`, `-x`). Result: attacker-controlled files (setuid binaries, device nodes) mounted over any directory the stream names, for example `/etc` or `/usr/local/etc`, as soon as the call returns. I did not run a crafted stream (no ZFS pool available to test here); the behaviour is read from the code and the libzfs flag semantics.
- Evidence: api.cr:183 default mounts; api.cr:176-177 `properties:` only adds overrides (`-o`), there is no way to say `-x mountpoint` and the doc does not warn.
- Fix: make the default safe for stream sources one does not control: default `mount: false`, document `properties: {"mountpoint" => "none", "canmount" => "off", "setuid" => "off", "devices" => "off", "exec" => "off"}` (these `-o` overrides win over the stream's), or add an `exclude:` list that maps to `-x`. Add a one-line warning to the README.
- Control: `ZFS.receive` now takes `trusted_stream: false` (default), `exclude:` and `mount: Bool?` (nil = `trusted_stream`). `ZFS.receive_plan` (pure) builds what is passed to libzfs: untrusted streams are not mounted (`nomount`), `mountpoint`, `sharenfs`, `sharesmb`, `jailed` are excluded (`-x`, as bare DATA_TYPE_BOOLEAN names in the props nvlist, verified against libzfs_sendrecv.c/zfs_main.c `parsepropname`) and `setuid=off`, `devices=off` are forced (`-o`); caller `properties:` win and are never also excluded (src/freebsd/zfs/api.cr:178-300). `trusted_stream: true` is the old zfs(8) behaviour; an explicit `mount:` always wins. NUL bytes in target/property names/values raise `ArgumentError`.
- Test: spec/zfs/hardening_spec.cr "receive_plan" (4 examples). Existing root specs (snapshot_root_spec) changed to pass `trusted_stream: true`.
- Residual risk / behaviour change: Parameter building proven by specs; effect inside libzfs only by a root run. BREAKING default: `receive` no longer mounts, ignores the stream's mountpoint and forces setuid/devices off unless `trusted_stream: true`. Only a root run on a ZFS pool can show that libzfs honours the `-x` list for a crafted stream and that nothing is mounted; not run here. Other properties from the stream (for example `exec`, `canmount`, quotas) are still applied; `-o`/`exclude:` can extend the list. A stream's `-R` descendants are covered by -x/-o the same way libzfs applies them to all.

### FS-4 Pool.import (and importable) trust pool metadata from disks and mount by default
- Severity: medium
- Status: fixed
- Where: src/freebsd/zfs/pool.cr:301-332 (esp. :302 `mount : Bool = true`, :316-317, :325), :278-291
- Class: filesystem / privilege
- Attacker / precondition: an attacker who can present a disk, a file image or a device directory that holds a crafted or foreign pool (removable media, a VM image, a file in a directory passed in `directories`), and a root caller that imports it.
- Impact: with `altroot: nil` (default) and `mount: true`, `zpool_enable_datasets` mounts every dataset at the `mountpoint` stored in the pool, for example over `/etc`, `/boot` or `/root`, with `setuid`/`devices` as stored (`readonly` is not offered at all). A pool GUID/name that equals an existing pool name is handled by libzfs, but the datasets are still mounted from the foreign pool. Same class as FS-3 but triggered by device content.
- Evidence: pool.cr:316-317 `zpool_import(hdl, config, new_name, altroot)` with nil altroot, pool.cr:323-326 enables datasets, no `readonly`/`-o` option exists in the signature.
- Fix: add `readonly: Bool` and `properties:` (passed as import props), default `altroot` to a fresh directory when the caller gives none or require it for non-system pools, and document `mount: false` + inspect + `Filesystem#mount` as the safe path.
- Control: `Pool.import` now calls `zpool_import_props` with a built property list instead of `zpool_import(altroot)`: new parameters `trusted: false`, `readonly:`, `properties:`, `mount_options:`, `mount: Bool?`. `Pool.import_plan` (pure) decides: datasets are only mounted when an `altroot` confines them (nil mount = altroot given or trusted); `mount: true` without altroot on an untrusted pool raises `ArgumentError`; `cachefile=none` is set (a foreign pool is not auto-imported at boot); mounted datasets get `nosuid` (via `zpool_enable_datasets` mntopts) unless overridden; `readonly: true` sets `readonly=on` (src/freebsd/zfs/pool_spec.cr:285-440, lib_zfs.cr zpool_import_props binding). `importable` and `import` reject NUL in directories/names.
- Test: spec/zfs/hardening_spec.cr "Pool.import_plan" (4 examples). Existing root spec and examples/zfs/scratch_pool.cr changed to `trusted: true` where they expect the pool's own mountpoint.
- Residual risk / behaviour change: Plan proven by specs; kernel/libzfs effect needs root. BREAKING default: `Pool.import(name)` without `altroot:` imports but does not mount; callers that relied on automatic mounting need `trusted: true` (or `altroot:`). Not exercised against a real pool here (no root, no ZFS pool): the zpool_import_props call and mntopts "nosuid" are only compile-checked.

### FS-5 Pool.create skips the in-use / mounted-device checks that zpool(8) performs
- Severity: low
- Status: partly-fixed
- Where: src/freebsd/zfs/pool_spec.cr:168-173 (`leaf`), src/freebsd/zfs/pool.cr (pool_spec.cr:246-264 `create`)
- Class: authorization / fail-open destructive operation
- Attacker / precondition: a privileged caller that passes a wrong or attacker-influenced device name (for example from a config file or a web form).
- Impact: `zpool_create` overwrites the labels and data of any device named, including one that holds a mounted UFS, an exported pool, or a swap device. The checks of zpool(8) (`check_in_use`, `check_device`, `-f` handling in zpool's vdev code) live in the zpool command, not in libzfs, and are not reproduced here (not verified against source in this environment; taken from libzfs/zpool structure). The kernel only refuses a device that is currently open as an active vdev.
- Evidence: `leaf` only decides `file` vs `disk` with `File.file?` (TOCTOU, then used as `type`) and prefixes `/dev/` for relative names; there is no `force:` parameter, no in-use probe, no `zpool_in_use`. A relative name like `../etc/x` becomes `/dev/../etc/x`.
- Fix: before `zpool_create`, call `zpool_in_use` (libzfs) for each leaf and refuse with a `BusyError` unless a `force: true` option is given; reject device names containing `..`.
- Control: `Pool.create(..., force: false)` first calls libzfs `zpool_in_use` on every leaf device (data, log, cache, spare) and raises `BusyError` when another pool's label is found (active, exported, spare, cache), unless `force: true` (`refuse_devices_in_use`, src/freebsd/zfs/pool_spec.cr). `PoolSpec` refuses device names with `..` components, NUL, or empty (`InvalidError`); `PoolSpec#device_paths` lists the leaves.
  Update (15.2.0): `Pool.create(..., force: false)` now also calls `refuse_busy_devices` (src/freebsd/zfs/pool_spec.cr): for every block-device leaf under /dev (regular files skipped, path and its realpath both checked) it compares against the `/dev/*` sources from `Mount.all` and the names from `Host.swap_devices` using the pure function `Pool.in_use_reasons(path, mount_sources, swap_devices)`, and raises `BusyError` ("<dev> is in use: /dev/ada0p2 is mounted, ...") unless `force: true`. Devices count as related when equal or one is a partition/slice/label/geli child of the other (`ada0`/`ada0p2`/`ada0s1a`/`ada0p2.eli`). The zfs module now requires `./mount` and `./host`.
- Test: spec/zfs/hardening_spec.cr "pool create" (the `..`/NUL refusal and path listing). The in-use probe itself needs a root run with a labelled device.; update (15.2.0): spec/zfs/hardening_spec.cr "in_use_reasons" (finds a mounted device and its partition relatives; finds active swap; does not confuse neighbours, files or other paths). The live Pool.create path with real mounts needs root and is not exercised.
- Residual risk / behaviour change (15.2.0): a device that is a consumer of a GEOM provider with an unrelated name (member of `mirror/gm0`, a gstripe, a geli provider under a different name) is not detected; no GEOM topology (kern.geom.confxml) is parsed. Mounts and swap are a racy snapshot (TOCTOU). Behaviour change: `create` can newly raise `BusyError` for mounted/swap devices; use `force: true`.
### FS-11 Pool::features walks a global table one entry past its end
- Severity: info
- Status: fixed
- Where: src/freebsd/zfs/features.cr:27-38 (reads `table[index]`), lib_zfs.cr:337 (`$spa_feature_table : ZfeatureInfo[1]`)
- Class: memory safety (out of bounds read)
- Attacker / precondition: none (internal); not attacker controlled.
- Impact: the loop stops at the first index that fails the self-consistency test, which on a complete table is always `index == SPA_FEATURES`, i.e. one element (about 56 bytes) read beyond the end of `spa_feature_table`. The read is of libzfs's data segment and is checked (`fi_feature == index`) before the pointer is used, so the practical risk is a crash on an unlucky layout (end of mapping), not an exploit.
- Evidence: features.cr:30-34; the bound `256.times` is not derived from the library's feature count.
- Fix: get the count from `zfeature_is_valid`/`SPA_FEATURES` through an exported symbol (`spa_feature_names`), or stop when `zfeature_lookup_name` fails before dereferencing the next element, and validate `fi_uname` with a readable-memory check.
- Control: `Pool.features` checks with `mincore(2)` that the whole next `zfeature_info_t` lies in mapped memory before dereferencing it, so the final one-past-the-end probe cannot fault (src/freebsd/zfs/features.cr, lib_zfs.cr `mincore`).
- Test: covered by the existing catalogue/feature specs (they run `Pool.features` unprivileged); no new example.
- Residual risk / behaviour change: the probe still reads up to one entry of the library's own data segment when it is mapped; harmless.

### FS-13 libzfs/libbe handles are released by GC finalizers without the lock
- Severity: info
- Status: partly-fixed
- Where: src/freebsd/zfs/dataset.cr:359-361, pool.cr:330-332, events.cr:153-155, be/api.cr:174-176
- Class: memory safety (use after free / data race)
- Attacker / precondition: none; needs a multi-threaded build (the project's specs use `-D without_mt`) and GC finalization while another thread is inside libzfs.
- Impact: `finalize` calls `zfs_close`, `zpool_close`, `libzfs_fini`, `libbe_close` without taking `ZFS.@@lock`, whereas every other call is serialised (library.cr:4-13). `libzfs_fini` on an `Events` handle in a finalizer is on its own handle, but `zfs_close` shares allocator state in libzfs. Single-threaded use is not affected.
- Evidence: finalize methods above vs `with_handle` in library.cr:12-14.
- Fix: do not close in `finalize` (leak-safe: document `close` or the block forms) or take the reentrant lock; for `BE::Handle` use a block-only API.
- Control: `Dataset`, `Pool`, `Events` and `BE::Handle` `finalize` only close the libzfs/libbe handle in a single-threaded build; with `preview_mt` or `execution_context` the finalizer does nothing (a finalizer runs on any thread without the libzfs lock), so callers there must `close` or use the block forms (src/freebsd/zfs/dataset.cr, pool.cr, events.cr, be/api.cr).
- Test: none (needs a multi-threaded build and GC timing).
- Residual risk / behaviour change: in multi-threaded builds an unclosed handle leaks until process exit.
