# rc: security notes

Part of the library-wide [threat model and review](../../../THREAT.md), which has the threat model, the shared controls (`SafeFS`, `AtomicFile`, fail-closed defaults) and the index of all findings. Usage is in the [README](README.md).

## Summary

2 findings: 2 fixed.

| ID | Severity | Status | Finding |
|---|---|---|---|
| CORE-5 | low | fixed | `RC::Conf.set` etc. accept arbitrary file paths and `..` (path traversal through `file:`/`root:`) |
| CORE-6 | low | fixed | `RC::Service` reads and trusts script text from the (possibly untrusted) root to decide enablement; executes root-controlled scripts on the host when `root:` is used without jail |

## Also affected

Findings recorded under another module that touch this one:

- CORE-2 (medium, fixed): `make_home` and `remove_home` follow symlinks inside an untrusted `root:` prefix (jail or mounted disk escape) (see [THREAT.md](../../../THREAT.md))
- CORE-4 (medium, fixed): `AtomicFile.write_if_changed`: symlink/hardlink/metadata handling, no O_EXCL, no fsync, TOCTOU (see [THREAT.md](../../../THREAT.md))
- CORE-14 (info, not-applicable): `Process.run` sites (pkg, chroot, bhyve): classification note (see [THREAT.md](../../../THREAT.md))

## Controls already in place

- src/freebsd/rc/conf.cr:48,89 variable names must match `NAME_RE` (anchored `\A..\z`) before any read/write; `quote` (conf.cr:150-158) escapes `\ " $ backtick`; NUL in values rejected (conf.cr:61); `rc.conf` is parsed, never evaluated by a shell.
- src/freebsd/rc/conf.cr:306-310 service names reject `/`, NUL, leading `.`, whitespace, empty (blocks `../` in `rc.conf.d/<service>` and in the script lookup, service.cr:56).
- src/freebsd/rc/service.cr:47,113 action names must match `ACTION_RE`; the script is executed with an argv array (no shell), `clear_env: true` and a fixed `PATH` (service.cr:121-129); `chroot` is invoked by absolute path `/usr/sbin/chroot`.

## Findings

### CORE-5 `RC::Conf.set` etc. accept arbitrary file paths and `..` (path traversal through `file:`/`root:`)
- Severity: low
- Status: fixed
- Where: src/freebsd/rc/conf.cr:62,82,260,282-297 (`resolve`, `path_in`), rc/service.cr:108-110
- Class: path traversal
- Attacker / precondition: caller passes an untrusted `file:` (service names are validated, file names are not).
- Impact: `Conf.set("a","b", file: "../../etc/master.passwd", root: "/jails/web")` writes outside the jail root; `file:` absolute with `root:` is joined (`File.join(root, "/etc")`) but `..` is not rejected. The docs say "an absolute path stays under it", which is false with `..`.
- Evidence: `path_in` = `File.join(root, path)` with no normalisation or containment check.
- Fix: reject `..` components and NUL in `file`, or `File.expand_path(File.join(root, file))` and require it to stay under `expand_path(root)`; combine with CORE-2 for symlinks.
- Control: `Conf.check_file!` (conf.cr) refuses NUL and any `..` component in `file:` for every method (set/get/delete/read/load/enabled?), with and without `root:`; below a root the walk itself also rejects `..`. Module docs now describe the real guarantee.
- Test: rc_security_spec.cr "refuses '..' and NUL in file: with and without root:"
- Residual risk / behaviour change: callers that passed `..` in `file:` now get `InvalidNameError`.

### CORE-6 `RC::Service` reads and trusts script text from the (possibly untrusted) root to decide enablement; executes root-controlled scripts on the host when `root:` is used without jail
- Severity: low
- Status: fixed
- Where: src/freebsd/rc/service.cr:72-78, 145-162, 120-129
- Class: process execution / privilege boundary
- Attacker / precondition: untrusted contents under `root:`.
- Impact: with `Service.new(name, root: untrusted_dir)` the script `<root>/etc/rc.d/<name>` is run via `chroot` as root; chroot is not a security boundary for a root process in the tree (documented as `chroot(8)` only; README says nothing about this). `literal`/`rcvar_of` parse with regexes on attacker text: `/^#{key}=.../m` with `key` fixed ("name", "rcvar"), so no ReDoS beyond linear; `Conf.rcvar(script_name)` re-validates via `check_service`, so a hostile `name=` value fails closed with `InvalidNameError`.
- Evidence: service.cr:127-128 (`chroot` then script) and 73 (`File.read` through symlinks, see CORE-2). `File.read` of the script has no size limit.
- Fix: document that `root:` execution is not a confinement; prefer `jail:`; bound reads.
- Control: reads of rc.conf files are bounded (`Conf::MAX_FILE` 4 MiB) and rc scripts read for `enabled?` are bounded (`Service::MAX_SCRIPT` 1 MiB) and never follow symlinks below `root:`. Docs (rc/README.md, Service class comment) now state that `root:` without `jail:` runs the script under chroot(8), which is not a confinement for a root process; untrusted trees must use `jail:`.
  Update (15.2.0): `RC::Service#execute` (so `start`/`stop`/`running?`/`run!`/...) raises `UntrustedRootError` when the service has a `root:` other than "/" and no `jail:` unless the caller passed `trusted_root: true` to `Service.new`; checked after action validation and script lookup, before anything is executed. Execution through `jail:` and with root "/" is unchanged; `exists?`, `script`, `enabled?` (text parsing) are unaffected. (src/freebsd/rc/service.cr, errors.cr, README.md)
- Test: rc_security_spec.cr "refuses to read an rc.conf above the limit", "does not read a symlinked or oversized rc script to decide enablement"; update (15.2.0): spec/rc/rc_security_spec.cr "refuses to run the script of a non-host root without trusted_root" (marker file is not written; reading still works), "accepts trusted_root: true"; spec/rc/service_root_spec.cr chroot example passes trusted_root: true.
- Residual risk / behaviour change (15.2.0): callers running scripts of a `root:` (chroot) must now pass `trusted_root: true`; with it, the script still runs as root on the host with chroot, which is not a confinement (caller's responsibility; use `jail:` for untrusted trees).
