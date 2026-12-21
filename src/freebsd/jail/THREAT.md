# jail: security notes

Part of the library-wide [threat model and review](../../../THREAT.md), which has the threat model, the shared controls (`SafeFS`, `AtomicFile`, fail-closed defaults) and the index of all findings. Usage is in the [README](README.md).

## Summary

5 findings: 3 fixed, 1 partly-fixed, 1 accepted.

| ID | Severity | Status | Finding |
|---|---|---|---|
| JAIL-5 | medium | partly-fixed | Jailed child (and bhyve) inherit every non-CLOEXEC fd of the parent; libvmmapi's fds are such |
| JAIL-6 | medium | fixed | Jailed process stays in the caller's session with the caller's controlling terminal (TIOCSTI), host groups and environment |
| JAIL-10 | low | fixed | `Spec#host_mounts` joins the mount point without normalising `..` |
| JAIL-12 | low | fixed | Throttle pipe numbers are chosen without a lock |
| JAIL-16 | info | accepted | Jail handles by jid are reused across removal (spawn/remove/update by number) |

## Also affected

Findings recorded under another module that touch this one:

- CORE-14 (info, not-applicable): `Process.run` sites (pkg, chroot, bhyve): classification note (see [THREAT.md](../../../THREAT.md))
- JAIL-1 (medium, fixed): OCI config.json can grant itself any host privilege (no policy layer) (see [src/freebsd/oci/THREAT.md](../oci/THREAT.md))
- JAIL-2 (medium, partly-fixed): Mount point symlink check can be bypassed (nested mounts, race); README claim is too strong (see [src/freebsd/oci/THREAT.md](../oci/THREAT.md))
- JAIL-4 (medium, fixed): Cpuset list parsing allocates the whole range before validating it (untrusted `cpu.cpus`) (see [src/freebsd/cpuset/THREAT.md](../cpuset/THREAT.md))

## Controls already in place

- jail/process.cr:88 the error pipe is close-on-exec. Line 90 `pdfork(cloexec: true)`. Line 103 the dup2-onto-self case clears CLOEXEC only for the intended stdio fd.
- jail/process.cr:95,218,271 `jail_attach_jd` (the descriptor) is used when the handle has one, so a reused jid cannot redirect it. Spawn failures are reported through the pipe and the child never continues unjailed (`report_failure` calls `_exit(127)`).
- jail/process.cr:196-198 the default stdio for `spawn` and `run` is `/dev/null` (`Close`), not inheritance.
- jail/descriptor.cr:20 jail descriptors are set CLOEXEC. jail/watch.cr:52 uses `kqueue1(O_CLOEXEC)`.
- jail/param_list.cr:88-91 parameter names are resolved by libjail against the kernel's `security.jail.param.*` tree. An unknown name raises. Values are typed by libjail (`jailparam_import`) and passed as jail_set iovecs, never as a command line or text config.
- jail/param_list.cr:161-163 the entry index is bounds-checked. Line 156-158 frees libjail allocations in `ensure`.
- jail/spec.cr:84-102,445-455 `create` and `mount_all` roll back mounts, devfs ruleset and rctl rules when a step fails.
- jail/spec.cr:272 `mac_do` rules are parsed and re-serialised (MAC::Do) before use.
- jail/throttle.cr:276-278 `throttle` refuses to shape a jail that shares the host's IP stack and has no addresses of its own. Line 239 `check_pf` refuses when pf is not ready.

## Findings

### JAIL-5 Jailed child (and bhyve) inherit every non-CLOEXEC fd of the parent; libvmmapi's fds are such
- Severity: medium
- Status: partly-fixed
- Where: jail/process.cr:85-131 (`Launcher.launch` closes only the parent pipe ends, lines 106-108), 218 and 271; bhyve/guest.cr:77,116 (Process.new/run: Crystal does not close inherited fds); bhyve/vm.cr:134 (`LibVmmapi.vm_open`).
- Class: privilege and sandboxing (fd leak across fork/exec)
- Attacker / precondition: a privileged process that holds a `Bhyve::VM` handle (the libvmmapi ctx stays open until `close` or GC finalisation, and `VM.all` hands out many), or any other library fd without CLOEXEC, and then calls `Jail::Handle#spawn`/`fork`/`OCI::Runtime#start`, or starts another bhyve guest. The code running in the jail is the attacker.
- Impact: the jailed process (including as non-root, since permissions are not rechecked on inherited fds) gets a read/write control fd of a VM (`/dev/vmm/<name>`: suspend, destroy, read and write guest memory) and `/dev/vmmctl`, or other host fds (directory fds are an escape from the jail root). A second bhyve guest process also gets them.
- Evidence: disassembly of `vm_openf` in /usr/lib/libvmmapi.so.7 shows both `open()` calls with flags `0x2` (O_RDWR only, no O_CLOEXEC = 0x100000). Neither `Launcher` nor `Guest` close or mark them. Crystal's own fds are CLOEXEC, which is why the problem is limited to C library fds.
- Fix: in the pdfork child, after `jail_attach` and the dup2s, call `closefrom(3)` (the stdio fds and the error-report pipe excepted) before `execve`/yielding. In `Bhyve::VM.open?` set `FD_CLOEXEC` with `fcntl` on `vm_get_device_fd(ctx)` (and on /dev/vmmctl if reachable), or open VM handles only while no child is spawned. For bhyve use `Process.new` after closing handles or pass an fd closing wrapper.
- Control: jail/process.cr `Launcher.cloexec_inherited` runs in the child of `spawn`/`run`/`fork` after the stdio dup2s: `close_range(3, ~0, CLOSE_RANGE_CLOEXEC)` (loop over `fcntl` as fallback), so no descriptor above 2 that lacked close-on-exec reaches the exec'd program (including the OCI non-root path, which execs inside `fork`). `Bhyve::VM.open?` sets FD_CLOEXEC on `vm_get_device_fd` so bhyve/bhyveload/jailed children do not inherit the libvmmapi handle.
- Test: spec/jail/security_spec.cr "FreeBSD::Jail::Launcher (JAIL-5)" (marks inheritable fds, leaves 0-2 alone, an exec'd shell cannot write to a leaked fd while the control without marking can), run via raw fork here.
- Residual risk / behaviour change: `/dev/vmmctl`, which libvmmapi may open internally, is not reachable from Crystal and is not marked; a bhyve started with `Process.new` still inherits any other non-CLOEXEC descriptor of the parent (Crystal cannot close others). In `fork` mode the in-jail Crystal block itself still has the descriptors (only programs it execs do not). Code that relied on passing a non-CLOEXEC fd (not 0-2) through `spawn` to the command must dup it onto 0-2.

### JAIL-6 Jailed process stays in the caller's session with the caller's controlling terminal (TIOCSTI), host groups and environment
- Severity: medium (low if stdio is never inherited)
- Status: fixed
- Where: jail/process.cr:85-131 (no `setsid`), oci/runtime.cr:84-86 (default `Inherit` stdio), 278 and 287-297 (the non-root path ignores `input/output/error` and always inherits), 270-274 (root path does not `setgroups`), jail/process.cr:311 (`ENV.to_h` merged unless `clear_env`).
- Class: privilege and sandboxing
- Attacker / precondition: code running in a jail started from an interactive terminal (the OCI `start` default, or `Jail#spawn(output: :inherit)`).
- Impact: the child is in the same session and process group with the tty as controlling terminal, so it can use TIOCSTI/job control signals to push keystrokes into the host shell that started it. This part is from knowledge of FreeBSD tty semantics; I did not test it. For the root path (`plan.root?`), the host's supplementary groups remain, because there is no `setgroups`. `Jail::Handle#spawn` with the default `clear_env: false` hands the whole host environment (for example `SSH_AUTH_SOCK`, tokens) to the jailed command.
- Evidence: `Launcher.launch` does `jail_attach`, `chdir`, dup2 and `execve` only. `Runtime#launch` (non-root) calls `handle.fork(chdir:, daemon:)` without passing any stdio.
- Fix: call `setsid()` in the child before `exec` (and `setgroups` with an explicit list for the root path), honour `input/output/error` in the non-root path, and default `clear_env` to true or document it prominently.
- Control: `Handle#spawn/run/fork` call `setsid(2)` in the child by default (`new_session: true`), so the command has no controlling terminal; `groups:` replaces supplementary groups (OCI's root path passes `[]`); OCI's non-root path now honours `input/output/error` (Close -> /dev/null in the jail, FileDescriptor -> dup2, Inherit unchanged); doc comments state that `clear_env: false` hands over the whole environment.
  Update (15.2.0): `Handle#spawn`, `#run` and `#fork` (src/freebsd/jail/process.cr) default to `clear_env: true`. The command gets a minimal environment: `PATH` (`Handle::DEFAULT_PATH`), `HOME=/` and `TERM` (the caller's if it matches a plain terminal-name pattern, else `dumb`), plus the caller's `env:`. The command lookup falls back to `DEFAULT_PATH`, never to the host's PATH. `fork` gained `env:` and `clear_env:` and replaces the child's `ENV` before running the block. Opt out with `clear_env: false`.
- Test: spec/jail/security_spec.cr "session and groups (JAIL-6, root)" (root only, not run here); `Runtime.redirect_stdio` is not covered unprivileged.; update (15.2.0): spec/jail/process_spec.cr "gives the command a minimal environment by default (JAIL-6)" and "gives a forked block a minimal environment unless clear_env: false (JAIL-6)" (root only, self-skip; not run here, compile-checked)
- Residual risk / behaviour change (15.2.0): BREAKING: commands run by `spawn/run/fork` no longer inherit the caller's environment (no LANG, SSH_AUTH_SOCK, proxy vars, ...); pass `env:` or `clear_env: false`. An explicit `clear_env: true` now also yields `HOME=/` and `TERM`/`PATH` where the caller did not give them (previously an empty base; affects OCI runtime and rc service only by adding HOME/TERM/PATH when the plan lacks them). `clear_env: false` still leaks everything.
### JAIL-10 `Spec#host_mounts` joins the mount point without normalising `..`
- Severity: low (library API; OCI cleans paths first)
- Status: fixed
- Where: jail/spec.cr:427 (`Path[root].join(spec.path.lchop('/'))`), 306-309 (`mount(from, at:)`)
- Class: filesystem (path traversal)
- Attacker / precondition: a caller that passes untrusted `at:` values straight to `Jail::Spec#mount`.
- Impact: `at: "/../../etc"` yields `root/../../etc` and the host path is mounted over (nmount follows `..`).
- Fix: reject `..` components (as `OCI::Converter#clean_path` does) in `Spec#mount`/`host_mounts`.
- Control: `Jail::Spec.check_mount_path!` rejects `..` components, NUL and empty paths in `Spec#mount` (all forms) and again in `host_mounts` (covers entries added through the `mounts` getter). Mount::Spec already required an absolute path.
- Test: spec/jail/security_spec.cr "Spec#mount paths (JAIL-10)".
- Residual risk / behaviour change: ArgumentError for such paths (previously accepted). A symlink inside the jail root is still followed by nmount (see JAIL-2).

### JAIL-12 Throttle pipe numbers are chosen without a lock
- Severity: low
- Status: fixed
- Where: jail/throttle.cr:136-140 (`free_pipes(used)` after listing), 141-145
- Class: resource exhaustion / TOCTOU on a shared kernel namespace
- Attacker / precondition: two concurrent `Handle#throttle` calls (different jails, different processes).
- Impact: both may pick the same pipe pair, so each overwrites the other's bandwidth limit, and `unthrottle` of one deletes the pipes still used by the other (the rule then points at a missing pipe and traffic drops or goes unshaped).
- Fix: serialise `throttle`/`unthrottle` with a flock on a lock file, or retry when `configure_pipe` finds the pipe already in use.
- Control: `Throttle.configure` and `Throttle.remove_network` run under an exclusive flock on `/var/run/freebsd-cr-throttle.lock` (`Throttle.locked`, opened 0600 with O_NOFOLLOW|O_CLOEXEC), so choosing and releasing pipe numbers is serialised across processes.
- Test: spec/jail/security_spec.cr "Throttle lock (JAIL-12)" (held during the block, released afterwards and on exceptions, symlink refused, mode 0600).
- Residual risk / behaviour change: tools other than this library that pick dummynet pipes are not covered. `throttle` needs /var/run writable (root anyway).

### JAIL-16 Jail handles by jid are reused across removal (spawn/remove/update by number)
- Severity: info
- Status: accepted
- Where: jail/process.cr:95 (`jail_attach(jid)` when no descriptor), jail/handle.cr:183-184, 215 (`jid` based update); jail/api.cr:33-45 (`Jail.find` returns jid handles); oci/runtime.cr:93,225
- Class: privilege and sandboxing (TOCTOU on an identifier)
- Impact: if a jail is removed and another is created with the same jid between lookup and use, the operation applies to the other jail. Jids increase monotonically so reuse needs a wraparound, which makes this theoretical; descriptor handles (`Jail.open`) are not affected.
- Fix: have `Jail.find` open a descriptor on FreeBSD 15 (`Jail.open`) for long-lived handles, as the code already supports.
- Control: unchanged (info). `Jail.find` still returns jid handles. The OCI runtime now compares the found jail's jid with the jid recorded at create (`start`, `teardown`), which covers the container case.
- Test: none specific (see JAIL-3).
- Residual risk / behaviour change: jid reuse needs a wraparound; descriptor handles (`Jail.open`) remain the recommended long-lived form.
