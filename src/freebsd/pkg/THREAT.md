# pkg: security notes

Part of the library-wide [threat model and review](../../../THREAT.md), which has the threat model, the shared controls (`SafeFS`, `AtomicFile`, fail-closed defaults) and the index of all findings.

## Summary

5 findings: 5 fixed.

| ID | Severity | Status | Finding |
|---|---|---|---|
| PKG-9 | medium | fixed | `Pkg::Event::Kind` (`PkgEventT`) does not match pkg.h of the installed libpkg |
| PKG-10 | medium | fixed | `Pkg::Event` payload accessors do not check the kind and several offsets are wrong |
| PKG-11 | low | fixed | Exceptions from the user's event callback unwind through libpkg frames |
| PKG-12 | low | fixed | `Pkg.bootstrap!` and `Pkg.init` inherit the caller's environment; libpkg lets the environment override configuration |
| PKG-13 | info | fixed | Documentation of `ForceMissing` flags is wrong in a security-relevant way |

## Also affected

Findings recorded under another module that touch this one:

- CORE-14 (info, not-applicable): `Process.run` sites (pkg, chroot, bhyve): classification note (see [THREAT.md](../../../THREAT.md))

## Controls already in place

- pkg/ensure.cr:40 `bootstrap!` uses an absolute stub path and an argv array with no shell (`Process.run(stub, ["bootstrap","-y"])`), stdin closed. The stub verifies the first pkg package.
- pkg/lib_pkg.cr:45-48 and package.cr:368-393 The `struct pkg_el` layout (8-byte payload plus type) matches /usr/local/include/pkg.h:620-628 (pkg 2.9.4). The type is checked before the payload is read. The element is freed after the copy.
- pkg/jobs.cr:177-182 `names.map(&.to_unsafe)` keeps both the strings and the argv array live across the call. pkg/jobs.cr:96-97 jobs freed in `ensure`. pkg/database.cr:63-65 lock released and handle closed on failure.
- pkg/job_flags.cr and pkg/add_flags.cr bit values match pkg.h (PKG_FLAG_* at pkg.h:405-424, PKG_ADD_* at :1098-1106). The explicit gap at bit 1 is handled.
- pkg/database.cr:218-228 `with_exclusive_lock` and `transaction` release and rollback in `ensure`/`rescue`.

## Findings

### PKG-9 `Pkg::Event::Kind` (`PkgEventT`) does not match pkg.h of the installed libpkg
- Severity: medium (memory safety, DoS of a privileged package-manager caller)
- Status: fixed
- Where: pkg/lib_pkg.cr:438-505; consumed by every accessor in pkg/event.cr and by users of `ev.kind`.
- Class: memory safety (wrong discriminant leads to the wrong union member being read as a pointer).
- Attacker / precondition: none needed beyond running against libpkg 2.x as installed on this host (pkg-2.9.4, /usr/local/include/pkg.h:1329-1397). Event text (repository messages, URLs, package names) is remote controlled.
- Impact: the header has `PKG_EVENT_PKG_FETCH_BEGIN` (=15) after `FETCH_FINISHED`, so `UPDATE_ADD` is 16, `PROGRESS_START` 30, `PROGRESS_TICK` 31, `ERROR` 36, `ERRNO` 37. The binding has no PkgFetchBegin and uses UpdateAdd=15 ... ProgressTick=30, Error=35, Errno=36. From value 15 up the binding's kind is off by one, and the error group is at 65536+ in the binding but sequential in the header. A callback that does `case ev.kind when .progress_tick?` then reads `progress_current` receives a different event's union (for example a `char*` read as `int64_t`), and for kinds that read strings it dereferences an arbitrary integer as a `char*` (segfault, or leak of memory contents into the message).
- Evidence: I compared pkg/lib_pkg.cr:439-505 with the enum at pkg.h:1329-1397 (verified by reading both; I did not run libpkg). The comment at lib_pkg.cr:438 says "two ranges: 0-36 normal, 65536+ error", which describes an older libpkg.
- Fix: regenerate the enum from pkg.h of the target pkg version (and gate on `pkg_version`), or map by name rather than numeric value. Add a spec that compares the values with `/usr/local/include/pkg.h`.
- Control: pkg/lib_pkg.cr `PkgEventT` regenerated in the order of pkg.h (pkg 2.9.4): `PkgFetchBegin` added at 15, everything after shifted, the error group is sequential (Error 36, Errno 37, ... DirMetaMismatch 65) and `RcScript` 66 added; the "65536+" comment was wrong and is replaced.
- Test: spec/pkg/layout_spec.cr compiles a C probe against /usr/local/include/pkg.h, compares the value of every Crystal member with the header, asserts the member count equals `PKG_EVENT_LAST` and `sizeof(pkg_event_t) == 4` (pending when the header or a compiler is missing). spec/pkg/event_payload_spec.cr pins PkgFetchBegin=15, UpdateAdd=16, ProgressTick=31, Error=36.
- Residual risk / behaviour change: numeric values of `Event::Kind` members changed (names unchanged). The enum is a snapshot of libpkg 2.9; a libpkg that reorders events needs it regenerated (the layout spec will fail on such a host; CI on FreeBSD 15.1 runs it against that image's header). Not gated on `pkg_version` at runtime.

### PKG-10 `Pkg::Event` payload accessors do not check the kind and several offsets are wrong
- Severity: medium
- Status: fixed
- Where: pkg/event.cr:30-42 (`message`, `url`), :80-96,100-141 (accessors), :147-157 (`payload_ptr`/`read_string_at`). Wrong layouts: :100-101 `error_no`, :105-108 `error_func`, :121-124 `error_arg`, :90-96 `update_done`/`update_total`, :32-35 `message` for `Debug`.
- Class: memory safety (unchecked union read, String.new on a wild pointer).
- Attacker / precondition: any code that calls an accessor, in particular for a kind it does not handle. The class comment (event.cr:10-12) claims accessors "return nil when the event kind does not carry that payload", which is false: none checks `kind`.
- Impact: calling `ev.message` on a `ProgressTick` event, or `ev.package` on a `Notice`, reinterprets the union and passes arbitrary bytes to `String.new`/`Package.new` (crash, wild pointer). Layout errors against pkg.h:1419-1600: `e_errno` is `{func*, arg*, int no}` (no at offset 16 of the payload), but `error_no` reads an `Int32` at offset 0 (half of `func`), `error_func` reads a pointer at offset 4, `error_arg` at offset 12 (misaligned, straddling two pointers) -- a guaranteed wild pointer for any `Errno` event. `e_upd_add` is `{total, done}` but `update_done` is read at offset 0 and `update_total` at 4 (swapped). `e_debug` is `{int level; char *msg}` but `message` reads a pointer at offset 0 for `Debug`.
- Evidence: all accessors read `payload_ptr` without branching on `@raw.value.type`. Layouts compared with the header (verified by reading).
- Fix: return nil unless `kind` is in the set that carries the payload (a `case kind` per accessor). Fix the offsets (func 0, arg 8, no 16; total 0, done 4; level 0, msg 8). Verify against pkg.h with a struct mirror in `LibPkg` instead of hand-computed offsets.
- Control: pkg/event.cr: every payload accessor now branches on `kind` and returns nil for kinds that do not carry that member (no union reinterpretation, no `String.new` of foreign data). Offsets are the constants of `Event::Offsets`, corrected to pkg.h: errno `{func 0, arg 8, no 16}`, `e_upd_*` `{total 0, done 4}`, `e_debug` `{level 0, msg 8}`, plugin msg at 8, upgrade events `{n 0, o 8}` (new_package at 0, old_package at 8; also old at 8 for InstallFinished), plus `message` for PluginInfo/PluginError and `error_*` for PluginErrno.
- Test: spec/pkg/layout_spec.cr (every offset against `offsetof(struct pkg_event, ...)` from the header), spec/pkg/event_payload_spec.cr ("reads each payload at the offset of its kind", "returns nil from accessors that do not belong to the kind" with poisoned integer payloads).
- Residual risk / behaviour change: accessors that used to return garbage for other kinds now return nil; `old_package`/`new_package` swapped to the C order (new is first); `update_done`/`update_total` swapped to the header order. `package` of upgrade events returns the new package. Offsets assume 64-bit.

### PKG-11 Exceptions from the user's event callback unwind through libpkg frames
- Severity: low
- Status: fixed
- Where: pkg/event.cr:179-182, :189-192.
- Class: memory safety (undefined behaviour at the C boundary).
- Attacker / precondition: a callback block that raises (including a `ReadError`/`ArgumentError` from its own logic).
- Impact: Crystal exceptions are not caught inside the C callback, so the raise unwinds across libpkg frames (no destructors, locks and sqlite state left open, possibly crashing or leaving the pkg database locked).
- Evidence: `@@callback.try(&.call(...))` has no `rescue`. The proc is registered as a C function pointer.
- Fix: `rescue ex` inside `@@c_callback`, store the exception and return non-zero, re-raise after the C call returns (as archive/reader.cr:64-67 already does).
- Control: pkg/event.cr `EventCallbacks.dispatch` (called by the C callback) rescues every exception from the user block, stores the first one, returns 1 to libpkg and skips later events. `EventCallbacks.raise_pending!` re-raises it after the libpkg call returned; it is called in `Jobs#solve`, `Jobs#apply`, `Database#update_repo` and `Database#add` (and so in `Pkg.ensure`), and cleared by `register`.
- Test: spec/pkg/event_payload_spec.cr "keeps an exception from the callback away from libpkg and re-raises it afterwards".
- Residual risk / behaviour change: the exception surfaces when the libpkg call returns, not at the raising event; libpkg keeps running (and may report its own error first for the non-zero return on query events). Callbacks used with other libpkg calls must call `EventCallbacks.raise_pending!` themselves.

### PKG-12 `Pkg.bootstrap!` and `Pkg.init` inherit the caller's environment; libpkg lets the environment override configuration
- Severity: low
- Status: fixed
- Where: pkg/ensure.cr:40-41 (`Process.run` without `env:`/`clear_env:`), pkg.cr:76-82 (`pkg_ini` reads the same environment).
- Class: process execution / privilege (environment inheritance).
- Attacker / precondition: the calling process runs as root with an environment an attacker influences (sudo with `env_keep`, a service started by a less-trusted parent).
- Impact: pkg.conf(5) says any option can be overridden by an environment variable of the same name. libpkg contains `REPOS_DIR`, `PKG_DBDIR`, `PKG_CACHEDIR`, `PKG_ROOTDIR`, `PKG_PLUGINS_DIR`, `PKG_ENV`, `SSL_NO_VERIFY_PEER`, `SSL_NO_VERIFY_HOSTNAME`, `SSL_CA_CERT_FILE`, `HTTP_PROXY` (strings verified in `/usr/local/lib/libpkg.so`). An attacker who controls them can point root's `pkg ensure` at an attacker repository, disable TLS verification and plant plugins. `bootstrap!` passes them on to `/usr/sbin/pkg`.
- Evidence: man pkg.conf (line 623: "An environment variable with the same name as the option ... overrides"). No env sanitising anywhere in pkg/ or pkg.cr.
- Fix: for `bootstrap!`, run with `clear_env: true` and a fixed `PATH`/`ASSUME_ALWAYS_YES`. For `Pkg.init`, document it, or add an option that unsets the `SSL_NO_VERIFY_*`, `REPOS_DIR`, `PKG_*` variables before `pkg_ini`.
- Control: `Pkg.bootstrap!` (pkg/ensure.cr) runs the stub with `clear_env: true`, a fixed `PATH` and only the proxy variables in `BOOTSTRAP_ENV_PASSTHROUGH` (parameter `env_passthrough`). `Pkg.init`/`init!` (pkg.cr) take `sanitize_env: false`; with `true` they delete the variables in `Pkg::UNSAFE_ENV` (REPOS_DIR, PKG_DBDIR, PKG_CACHEDIR, PKG_ROOTDIR, PKG_PLUGINS_DIR, PKG_ENV, SSL_NO_VERIFY_*, SSL_*_FILE) from the process before `pkg_ini`; docs on both explain the override.
  Update (15.2.0): `Pkg.init`/`init!` (src/freebsd/pkg.cr) now default to `sanitize_env: true`: `Pkg.sanitize_env!` deletes from the process every variable with prefix `PKG_` or `SSL_` and those in `Pkg::UNSAFE_ENV` (REPOS_DIR, PACKAGESITE, ASSUME_ALWAYS_YES, ABI, ALTABI, OSVERSION, IGNORE_OSVERSION, REPO_AUTOUPDATE, HANDLE_RC_SCRIPTS, ...) before `pkg_ini`. Proxy variables (HTTP_PROXY etc.) are never touched. Named allow-list `env_passthrough: [...]` keeps listed variables; opt out with `sanitize_env: false`. `Pkg.ensure` (pkg/ensure.cr) takes the same two parameters and passes them to `init`; `bootstrap!` already ran with a cleared environment.
- Test: none (needs a bootstrap or a process-wide environment change; the `bootstrap_needed?` decision specs are unchanged).; update (15.2.0): spec/pkg/ensure_spec.cr "Pkg.sanitize_env! removes libpkg override variables, keeps proxies and the allow-list"
- Residual risk / behaviour change (15.2.0): BREAKING: `Pkg.init`, `Pkg.init!` and `Pkg.ensure` now delete PKG_*, SSL_* (incl. SSL_CERT_FILE-style custom CA settings) and pkg.conf-override variables from the process environment by default (global, persists after init). Callers relying on e.g. PKG_DBDIR/PKG_CACHEDIR/REPOS_DIR/SSL_CA_CERT_FILE from the environment must pass `env_passthrough: [...]` or `sanitize_env: false`. Env deletion is process-wide, not restored.
### PKG-13 Documentation of `ForceMissing` flags is wrong in a security-relevant way
- Severity: info
- Status: fixed
- Where: pkg/add_flags.cr:21-22 ("Install even if the archive checksum does not match"), pkg/job_flags.cr:33-34 ("even if their checksum does not match the repository").
- Class: authorization / fail-open documentation.
- Impact: `PKG_ADD_FORCE_MISSING` / `PKG_FLAG_FORCE_MISSING` mean "install although dependencies are missing" (`pkg add --force-missing`: "Force the installation of the package with missing dependencies", verified in `man pkg-add`), not "skip checksum". A reader may either use it as a (non-existent) way to ignore a checksum, or believe checksums are not enforced.
- Fix: correct both comments.
- Control: pkg/add_flags.cr and pkg/job_flags.cr: the `ForceMissing` docs now say it proceeds although dependencies/requirements are missing (`pkg add --accept-missing`) and does not skip or relax checksum/signature verification.
- Test: n/a (documentation).
- Residual risk / behaviour change: none.
