# kld: security notes

Part of the library-wide [threat model and review](../../../THREAT.md), which has the threat model, the shared controls (`SafeFS`, `AtomicFile`, fail-closed defaults) and the index of all findings. Usage is in the [README](README.md).

## Summary

1 findings: 1 fixed.

| ID | Severity | Status | Finding |
|---|---|---|---|
| SYS-7 | low | fixed | Kld.load passes the name straight to kldload(2); a path loads any file |

## Also affected

Findings recorded under another module that touch this one:

- SYS-8 (low, fixed): Raw LibC path calls do not reject embedded NUL in the String (see [THREAT.md](../../../THREAT.md))

## Controls already in place

- kld/api.cr:245-247 `c_string` stops at the first NUL inside the fixed `kld_file_stat` arrays; api.cr:217-219,228-230 version fields set to `sizeof` as the syscalls require; api.cr:55 error from `kldnext` checked; api.cr:56,90,220,231 races with unload tolerated (ENOENT).
- kld/api.cr:127-130 `ensure_loaded` tolerates the already-loaded case; the kernel itself enforces PRIV_KLD_LOAD, jail and securelevel (kld/README.md:13-14).

## Findings

### SYS-7 Kld.load passes the name straight to kldload(2); a path loads any file
- Severity: low
- Status: fixed
- Where: kld/api.cr:113-121 (`load`), kld/api.cr:125-131 (`ensure_loaded`)
- Class: process/privilege (loading code into the kernel)
- Attacker / precondition: a root caller passes an externally influenced name (a config value, a jail parameter, API input).
- Impact: kldload treats a name containing `/` as a file path, so `"../../tmp/x.ko"` or `"/home/u/evil.ko"` loads arbitrary code into the kernel (subject to securelevel and MAC, which the binding does not add). A name with an embedded NUL is silently cut at the NUL by the C call, so a prefix/suffix check done in Crystal can be bypassed (`"if_bridge\0/tmp/x.ko"` passes `loaded?` as `"if_bridge"`-like checks done on the full string differ from what the kernel sees).
- Evidence: kld/api.cr:115 `LibKld.kldload(name)` with no validation, unlike kenv which validates (kenv/api.cr:133-139). Verified by reading; I did not load anything.
- Fix: in `load`, reject names containing `/`, NUL or leading `-` unless the caller opts in with an explicit `path:` argument; for the name form require `\A[A-Za-z0-9_]+(\.ko)?\z`.
- Control: `Kld.load(name, *, path = false)` (kld/api.cr) requires `Kld::MODULE_NAME` (`[A-Za-z0-9_][A-Za-z0-9_.+-]*`, no `/`) and rejects empty, leading `-` and NUL with `InvalidError` before calling kldload(2); a file path is accepted only with explicit `path: true`. `ensure_loaded(name, path:)` forwards it.
- Test: spec/kld/kld_spec.cr "refuses paths, leading dashes and NUL in a module name before calling the kernel", "still accepts a plain name and the explicit path form reaches the kernel"; spec/kld/kld_root_spec.cr updated to `path: true`
- Residual risk / behaviour change: `Kld.load("/path/x.ko")` and `ensure_loaded("/path/x.ko")` now need `path: true` (README updated). With `path: true` the caller owns the trust decision; securelevel/MAC still apply in the kernel.
