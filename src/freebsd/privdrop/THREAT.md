# privdrop: security notes

Part of the library-wide [threat model and review](../../../THREAT.md), which has the threat model, the shared controls (`SafeFS`, `AtomicFile`, fail-closed defaults) and the index of all findings. Usage is in the [README](README.md).

## Summary

2 findings: 2 fixed.

| ID | Severity | Status | Finding |
|---|---|---|---|
| CORE-13 | low | fixed | `Privdrop::Env.scrub` list is incomplete |
| SBX-12 | low | fixed | `Privdrop.drop` is not self-checking; `Env.scrub` is an incomplete denylist applied after setuid |

## Controls already in place

- src/freebsd/privdrop/env.cr:6-30 scrubs `LD_*` (partial list) and resets PATH; jail/process.cr:311 supports `clear_env`.
- src/freebsd/privdrop/drop.cr:143-153 `drop` runs the fixed order groups (initgroups, or setgroups(0)) -> chroot -> setgid -> setuid -> env scrub. setuid is last and every step raises on failure.
- src/freebsd/privdrop/drop.cr:17 `chdir("/")` directly after `chroot`.
- src/freebsd/privdrop/env.cr:6-30 `Env.scrub` removes the LD_*/IFS/ENV/BASH_ENV variables and forces PATH=/usr/bin:/bin.

## Findings

### CORE-13 `Privdrop::Env.scrub` list is incomplete
- Severity: low
- Status: fixed
- Where: src/freebsd/privdrop/env.cr:6-23
- Class: privilege / environment
- Attacker / precondition: attacker controls the environment of a privileged program that relies on `scrub`.
- Impact: not removed: `LD_PRELOAD_FDS`, `LD_LIBRARY_PATH_FDS`, `LD_32_*`/`LD_32_PRELOAD`, `LD_LIBRARY_PATH_RPATH`, `LD_BIND_NOW`, `LD_TRACE_LOADED_OBJECTS`, `LD_SHOW_AUXV`, `LD_LOADFLTR`, `MALLOC_CONF`, `LOCALDOMAIN`/`RES_OPTIONS`, `TZ`, `NLSPATH`, `LANG*`. (Dynamic-linker variables are ignored by rtld for setuid binaries, so the practical risk is when this process execs a non-setuid helper after dropping privilege or for ones like `MALLOC_CONF` in the same process.) Inheritance by child: `jail/process.cr:311` inherits `ENV.to_h` unless `clear_env: true`; `rc/service.cr` and `oci/runtime.cr:293` do pass `clear_env: true`.
- Evidence: the constant list. Not verified against rtld's full variable list on this host.
- Fix: use an allow-list (keep only a few variables) rather than a deny-list, or `clear_env: true` when execing after dropping privileges.
- Control: privdrop/env.cr: `scrub` removes every variable starting with `LD_` or `DYLD_` (covers the whole rtld family) plus MALLOC_CONF, MALLOC_OPTIONS, LOCALDOMAIN, RES_OPTIONS, HOSTALIASES, NLSPATH, PATH_LOCALE; new allow-list `Env.keep_only(keep = TERM LANG LC_ALL TZ)` removes everything else and sets PATH. README updated (it listed only the old names).
- Test: spec/privdrop/drop_spec.cr "scrub removes the whole LD_ family and other loader/allocator variables", "keep_only removes everything but the kept names" (restores the environment)
- Residual risk / behaviour change: `scrub` is still a deny-list (TZ, LANG, ... kept); use `keep_only` or `clear_env: true` for exec after privilege drop.

### SBX-12 `Privdrop.drop` is not self-checking; `Env.scrub` is an incomplete denylist applied after setuid
- Severity: low
- Status: fixed
- Where: src/freebsd/privdrop/drop.cr:138-157 (no post-condition), src/freebsd/privdrop/env.cr:6-18, 25-32
- Class: privilege and sandboxing
- Attacker / precondition: caller error or an environment variable the list does not cover; only matters if the process later runs `exec`.
- Impact: `drop(uid: 0, gid: 0)` succeeds silently (setuid(0) as root is a no-op), and nothing verifies afterwards that `getuid/geteuid/getgid/getegid` equal the targets, that `getgroups` is empty or as requested, or that `setuid(0)` now fails. `Env.scrub` misses, for example, `LD_32_*`, `LD_LIBRARY_PATH_FDS`, `LD_PRELOAD_FDS`, `LD_LIBMAP_DISABLE`, `LD_BIND_NOW`, `MALLOC_CONF`, `TMPDIR`, `NLSPATH`, `LOCPATH`. It runs after the uid drop, so it cannot protect operations done earlier. After `cap_enter` a child cannot `exec` (except `fexecve`), so the practical exposure is limited to pre-sandbox exec.
- Evidence: reading `drop`/`scrub`.
- Fix: add a verify step (`getresuid`/`getresgid`, `setuid(0)` must return EPERM unless target uid is 0, reject uid 0/gid 0 unless `allow_root: true`); switch the scrub to an allow-list of variables to keep.
- Control: `Privdrop.drop` now checks its own result (`verify_drop`, src/freebsd/privdrop/drop.cr): real and effective uid and gid are the requested ones, no supplementary group other than the primary one when no user name was given, and for a non-root target `setuid(0)` must fail; otherwise `Privdrop::NotDroppedError`. `Env.scrub` was widened by CORE-13 (all `LD_*` / `DYLD_*`, `MALLOC_CONF`, ...) and `Env.keep_only` is an allow-list alternative. `AuditHelper::TokenBuffer#text` now refuses a NUL byte.
- Test: spec/privdrop/drop_spec.cr; spec/casper/audit_token_nul_spec.cr
- Residual risk / behaviour change: The environment scrub still runs after the uid drop; code that execs earlier must call `Env.keep_only` itself.
