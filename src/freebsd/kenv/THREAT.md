# kenv: security notes

Part of the library-wide [threat model and review](../../../THREAT.md), which has the threat model, the shared controls (`SafeFS`, `AtomicFile`, fail-closed defaults) and the index of all findings. Usage is in the [README](README.md).

## Summary

1 findings: 1 fixed.

| ID | Severity | Status | Finding |
|---|---|---|---|
| SYS-13 | low | fixed | LoaderConf reads and replaces files by path (inherits the AtomicFile weaknesses) |

## Also affected

Findings recorded under another module that touch this one:

- CORE-4 (medium, fixed): `AtomicFile.write_if_changed`: symlink/hardlink/metadata handling, no O_EXCL, no fsync, TOCTOU (see [THREAT.md](../../../THREAT.md))

## Controls already in place

- kenv/api.cr:133-139 variable names rejected when empty, containing NUL or `=`, or longer than 128 bytes; kenv/api.cr:55-58 values longer than 128 bytes or containing NUL rejected before `KENV_SET`; kenv/api.cr:27,30 get buffer is value limit + 1 and zero-filled.
- kenv/api.cr:97-109 dump: size query, 4 KiB slack, and a retry when the last buffer byte is non-NUL; kenv/api.cr:117-130 `parse_dump` only slices inside the buffer.
- kenv/loader_conf.cr:87-92 `LoaderConf#set` rejects `"`, newline and NUL in values and requires `[A-Za-z0-9_.\-\[\]]+` names (no newline/quote injection into loader.conf); loader_conf.cr:41-48 writes only when changed, via `AtomicFile`.

## Findings

### SYS-13 LoaderConf reads and replaces files by path (inherits the AtomicFile weaknesses)
- Severity: low
- Status: fixed
- Where: kenv/loader_conf.cr:34-36 (`File.exists?(path) ? File.read(path)`), kenv/loader_conf.cr:41-48 and :121-123 (write through `AtomicFile.write_if_changed`)
- Class: filesystem (symlink following, TOCTOU, temp file) -- the trigger class of this review
- Attacker / precondition: the target directory (default `/boot`, `/boot/loader.conf.d`) is writable by a non-root user, or the path is caller-supplied.
- Impact: `read` follows a symlink at `loader.conf` and `rename` in `AtomicFile` then replaces the link rather than its target; a boot configuration file can be redirected or its content lost. A bad `loader.conf` affects the next boot (kernel tunables, module loading). The mode of a new file is the process umask default (0644) unless `mode` is passed; loader.conf holds no secrets, so that is acceptable here.
- Evidence: loader_conf.cr:35 (exists check then read, two steps), loader_conf.cr:47 delegates to `AtomicFile` (see its own review). Not run.
- Fix: no change in this file beyond what is done in `AtomicFile` (open with O_NOFOLLOW/O_EXCL for the temp file, fsync, rename); in `LoaderConf.read` open the file once (`File.open`) instead of `exists?` then `read`.
- Control: `LoaderConf.read` (kenv/loader_conf.cr) uses `SafeFS.read_file` (single O_NOFOLLOW|O_NONBLOCK open, regular file only, 16 MiB cap) and rejects empty/NUL paths with `Kenv::InvalidError`; `update`/`write` pass through `AtomicFile.write_if_changed`, whose last component is never followed; both take `follow_symlinks: false` (opt-in resolves a link once). `set` also rejects `\r` in values (name/quote/newline/NUL checks already existed).
- Test: spec/kenv/loader_conf_spec.cr "does not follow a symlink at loader.conf for reading or writing", "does not block on a FIFO or accept a NUL path", "refuses a carriage return in a value"
- Residual risk / behaviour change: a `loader.conf` that is a symlink now raises `SafeFS::SymlinkError` unless `follow_symlinks: true` is passed.
