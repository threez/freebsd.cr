# procstat: security notes

Part of the library-wide [threat model and review](../../../THREAT.md), which has the threat model, the shared controls (`SafeFS`, `AtomicFile`, fail-closed defaults) and the index of all findings. Usage is in the [README](README.md).

## Summary

2 findings: 2 fixed.

| ID | Severity | Status | Finding |
|---|---|---|---|
| SYS-10 | low | fixed | procstat memory_map trusts a hard-coded kinfo_vmentry size |
| SYS-11 | low | fixed | Procstat::Process detail calls act on a stored pid (pid reuse) |

## Controls already in place

- procstat/process.cr:496-501 every kinfo_proc record has `ki_structsize` compared with the compiled-in `KP::SIZE` and the loop is bounded by the returned length; mismatch raises. process.cr:487-490 size query then 25 % slack and retry on ENOMEM.
- procstat/lib_procstat.cr:203-228 `Record` reads use bounds-checked slices (`@bytes[offset, n]`), strings are cut at NUL and at the field size.
- procstat/process.cr:281-284 path buffer is zero-filled and `procstat_getpathname` is given its length; process.cr:421 handle closed in `ensure` (process.cr:426); process.cr:320,356 `list.null?` checked, free functions called in `ensure`.
- procstat/files.cr:236-252 `sockaddr` clamps `sa_len` to the 128-byte buffer (files.cr:240) and rescues `ArgumentError` for short/odd addresses; files.cr:180,335 `procstat_freefiles`/`freevmmap` in `ensure`.
- procstat/files.cr:204 errbuf sized to `_POSIX2_LINE_MAX`.

## Findings

### SYS-10 procstat memory_map trusts a hard-coded kinfo_vmentry size
- Severity: low
- Status: fixed
- Where: procstat/process.cr (via files.cr:321-336) `memory_map`: `Bytes.new(list + index * KVE::SIZE, KVE::SIZE)`; procstat/lib_procstat.cr:161 `KVE::SIZE = 1160`
- Class: memory safety (struct layout)
- Attacker / precondition: not attacker driven; a FreeBSD release or architecture whose `struct kinfo_vmentry` differs from 1160 bytes (the header comment limits the layout to 15.1 amd64/arm64 LP64).
- Impact: `procstat_getvmmap` returns `count` records of the kernel's own `kve_structsize`; with a smaller kernel struct the loop reads past the malloc'd buffer (heap over-read leaking memory into `path`/fields), with a larger one fields are misparsed. The kinfo_proc path does check this (process.cr:499), the vmentry path does not.
- Evidence: no `kve_structsize` (offset 0) comparison in `memory_map`. Verified by reading only.
- Fix: read `entry.i32(0)` of the first record and raise unless it equals `KVE::SIZE` (or use it as the stride), before iterating.
- Control: `Process#memory_map` (procstat/files.cr) reads `kve_structsize` of the first record and raises `Procstat::SystemError` unless it equals `KVE::SIZE` before indexing records.
- Test: spec/procstat/procstat_spec.cr "still reads the memory map of this process" (positive path; the mismatch branch needs a different kernel layout and is not testable here)
- Residual risk / behaviour change: none on 15.x amd64/arm64; other layouts fail with an error instead of over-reading.

### SYS-11 Procstat::Process detail calls act on a stored pid (pid reuse)
- Severity: low
- Status: fixed
- Where: procstat/process.cr:418-427 (`with_kinfo` passes the saved kinfo_proc), used by `arguments`, `environment`, `files`, `memory_map`, `limits`, ...
- Class: TOCTOU
- Attacker / precondition: a long-lived `Process` snapshot of a process that exits, followed by pid reuse by another user's process.
- Impact: libprocstat looks the process up by `ki_pid` only, so `arguments`/`environment`/`files` can return another process's data (for a root caller, other users' command lines and environments, which often carry secrets) while the object still claims the old identity. `==` (process.cr:389) compares start time, the detail methods do not.
- Evidence: process.cr:424 passes only the saved bytes; no `started_at` comparison before use. Verified by reading.
- Fix: in `with_kinfo` re-query `Procstat.process?(pid)` and compare `started_at` (and `ppid`), raising `NotFoundError` on mismatch.
- Control: `Process#with_kinfo` (procstat/process.cr), used by arguments/environment/files/memory_map/limits/..., re-queries `Procstat.process?(pid)` and requires `==` (pid and start time) with the snapshot, else raises `NotFoundError`.
- Test: spec/procstat/procstat_spec.cr "raises NotFoundError for a snapshot whose process is gone"
- Residual risk / behaviour change: one extra sysctl per detail call; a microsecond-wide window remains between the check and libprocstat's own pid lookup. ppid is not compared (it changes legitimately on reparenting).
