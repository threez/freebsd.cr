# pf: security notes

Part of the library-wide [threat model and review](../../../THREAT.md), which has the threat model, the shared controls (`SafeFS`, `AtomicFile`, fail-closed defaults) and the index of all findings. Usage is in the [README](README.md).

## Summary

6 findings: 6 fixed.

| ID | Severity | Status | Finding |
|---|---|---|---|
| PF-2 | low | fixed | Anchor names: only the leading '/' is rejected, '..' and '//' pass |
| PF-5 | low | fixed | The /dev/pf descriptor outlives privilege drops and is inherited by fork() children |
| PF-6 | low | fixed | Unbounded growth loops driven by kernel-reported sizes |
| PF-3 | info | fixed | Transaction rollback errors are swallowed |
| PF-4 | info | fixed | Default `anchor: ""` means the whole firewall |
| PF-9 | info | fixed | Non-reentrant libc lookups |

## Also affected

Findings recorded under another module that touch this one:

- PF-1 (low, fixed): Embedded NUL accepted in rule strings and in IP text (validation/kernel mismatch) (see [src/freebsd/net/THREAT.md](../net/THREAT.md))

## Controls already in place

- Sweep-wide: no use of backticks/`system`/`sh -c`/`popen` anywhere in src; every external program is run with an argv array and an absolute path (`/usr/sbin/bhyve`, `/usr/sbin/bhyveload`, `/usr/sbin/pkg`, `/usr/sbin/chroot`); no non-secure `Random`; no `Tempfile`/`mktemp`/`/tmp` literals in src; `Random::Secure` for all salts/keys (wireguard.cr:84,92, pf/dsl.cr:688,777, crypt.cr:29).
- src/freebsd/pf/device.cr:36 /dev/pf is opened `O_RDWR | O_CLOEXEC`, so the fd does not survive exec.
- src/freebsd/pf/device.cr:20-27 `PF.close` closes the process-wide descriptor, for use before dropping privileges.
- src/freebsd/pf/device.cr:34 the lazy open of /dev/pf is serialised by a reentrant mutex.
- src/freebsd/pf/device.cr:117-126 `copy_name` rejects strings that do not fit the C array with the NUL, and strings with an embedded NUL. It zero-fills the target first.
- src/freebsd/pf/device.cr:129-135 `read_name` is bounded by the array capacity.
- src/freebsd/pf/device.cr:56 ioctl retries on EINTR only.
- src/freebsd/pf/device.cr:71-90 the nvlist reply buffer is bounded (64 MiB cap). `nvlist_pack` and `nvlist_unpack` results are null-checked, the reply is destroyed in `ensure`, and the packed buffer is freed in `ensure`.
- src/freebsd/pf/ruleset.cr:7,31 `ruleset`/`load` call `validate!` before anything reaches the kernel. All DSL problems are collected and raised as `RuleError` (dsl.cr:54).
- src/freebsd/pf/ruleset.cr:172-187 loading uses a DIOCXBEGIN/DIOCXCOMMIT transaction with rollback, so a half-loaded rule set cannot be left active. The kernel ticket protects against concurrent loaders.
- src/freebsd/pf/address.cr:163-167 table names are validated: length, whitespace, `<`, `>`, `!`.
- src/freebsd/pf/address.cr:133-134,176-181 IP addresses go through `inet_pton`, and prefix lengths are range-checked per family.
- src/freebsd/pf/table.cr:29-30 table entry prefix length is checked to be 0..max before `to_u8`.
- src/freebsd/pf/address.cr:520-525 ports are checked to be 0..65535.
- src/freebsd/pf/ether.cr:26,39 MAC addresses and masks are validated.
- src/freebsd/pf/dsl.cr:302,923-924 label length, anchor name length (< MAXPATHLEN), empty names and a leading `/` are rejected.
- src/freebsd/pf/dsl.cr:94-103 interface names are length-checked against IFNAMSIZ.
- src/freebsd/pf/dummynet_target.cr:21-24 dnpipe/dnqueue numbers are checked to be 0..65535.

## Findings

### PF-2 Anchor names: only the leading '/' is rejected, '..' and '//' pass
- Severity: low
- Status: fixed
- Where: src/freebsd/pf/dsl.cr:921-927 (`anchor_rule`), 930-936 (`inline`: only '/' is rejected); src/freebsd/pf/ruleset.cr:23,30,39 (the `anchor:` argument of `load`/`flush`/`rules`/`anchors` is not validated, only length and NUL via `copy_name`)
- Class: path traversal (pf anchor paths, not the file system)
- Attacker / precondition: untrusted text used as an anchor name or as the `anchor:` argument, for example a per-tenant name. The anchor-call name `"../other"` or `"a//b"` is accepted.
- Impact: the kernel interprets `../` in anchor-call names. I believe pf resolves it relative to the parent anchor, so a rule could call an anchor outside the caller's subtree. I did not verify the kernel's parsing, so this is unverified. At minimum an unvalidated `anchor:` can load or flush a different anchor than intended, for example `flush(anchor: "myapp/../..")`.
- Evidence: the only checks are `empty?`, `bytesize >= MAXPATHLEN` and `starts_with?('/')` (dsl.cr:923).
- Fix: in one helper (for example `PF.valid_anchor!`, used by the DSL and by `load`/`flush`/`rules`/`anchors`) reject empty path components, `.` and `..` components, and NUL.
- Control: `PF.anchor_problem` / `PF.check_anchor!` (pf/device.cr) refuse empty names (unless allowed), NUL, over-long names, a leading '/', and empty, `.`, `..` components; `*` only as the last component of an anchor call (wildcard). Used by `PF.load`, `flush`, `rules`, `anchors` (ruleset.cr) and by the DSL `anchor`/`nat_anchor`/`rdr_anchor`/`binat_anchor` and inline anchors (dsl.cr). Inline-anchor path components are therefore checked as well.
- Test: spec/pf/hardening_spec.cr "refuses anchor names that climb or are malformed (PF-2)"
- Residual risk / behaviour change: kernel resolution of `../` was not verified; the library now never sends it. Names that formerly passed with `//`, trailing '/', `.`/`..` now raise InvalidError/RuleError. `Table.*(anchor:)` arguments are not routed through check_anchor! (only NUL/length via copy_name). `ether_rules`, `ether_anchors` and the DSL's `ether_anchor` are (since `ether_anchor` exists). `PF::Conf` additionally refuses quotes, backslashes, `$` and control characters, so an anchor name cannot add a statement to pf.conf.

### PF-5 The /dev/pf descriptor outlives privilege drops and is inherited by fork() children
- Severity: low
- Status: fixed
- Where: src/freebsd/pf/device.cr:5,34-44 (cached `@@fd`; closed only by an explicit `PF.close`)
- Class: privilege and sandboxing (fd leak)
- Attacker / precondition: a program that opens pf as root, then drops privileges or forks a worker (`fork`/`pdfork` without exec, which the project uses, see CLAUDE.md) and runs less trusted code in it.
- Impact: the unprivileged process still holds a read-write /dev/pf descriptor, so it can still change the firewall with ioctls. O_CLOEXEC protects only across exec. Conversely, after `cap_enter` the lazy `open` fails, because /dev/pf is outside the sandbox, so pf calls have to happen before entering capability mode.
- Evidence: the fd is stored in a class variable and never closed automatically. `PF.close`'s docs mention dropping privileges, but nothing enforces it.
- Fix: document that `PF.close` must run before `fork` or a privilege drop, and optionally add `PF.fork_safe!`. This is mainly a documentation control.
- Control: doc only. `PF.close` doc comment (pf/device.cr) and pf/README.md now state that the descriptor is inherited by fork, must be closed before a fork/privilege drop, and that pf work must precede Capsicum.enter.
  Update (15.2.0): there is no long-lived /dev/pf descriptor. `PF.ioctl` runs inside `PF.with_device`, which opens /dev/pf (O_RDWR|O_CLOEXEC), yields the fd and closes it in `ensure` (src/freebsd/pf/device.cr). `with_device` is reentrant (nested calls reuse the same fd, under a reentrant mutex), so `PF.with_device { }` batches calls on one descriptor, and `Transaction#run` (ruleset.cr) wraps the whole DIOCXBEGIN..COMMIT/ROLLBACK sequence (including ticketed rule/table adds) in it, so one descriptor is held for the transaction. `PF.close` is kept as a no-op.
- Test: none; update (15.2.0): spec/pf/device_fd_spec.cr "keeps no descriptor open between operations", "holds one descriptor for a with_device block and closes it afterwards", "holds one descriptor across a whole transaction and leaves none behind" (root + pf.ko, NOT run here: not root), "does not leak a descriptor when the device cannot be opened" (ran, unprivileged), "keeps PF.close as a harmless no-op".
- Residual risk / behaviour change (15.2.0): inside a `with_device` block the fd exists for the block's duration (code run in the block that forks inherits it, so do not fork inside). Cost: open+close of a device node measured at about 0.4 microseconds (/dev/null proxy; /dev/pf is root-only so not measurable here), per ioctl; multi-ioctl operations (listing, nvlist retries) open once per ioctl; use with_device to batch. Other fibers needing pf wait while a with_device block runs (global lock). Behaviour change: `PF.close` no longer does anything and is no longer needed before fork/privilege drop; callers that relied on the cached descriptor still working after a privilege drop now fail (open EACCES), so do pf work before dropping privileges or in a privileged helper. pf calls still cannot be made after Capsicum.enter.
### PF-6 Unbounded growth loops driven by kernel-reported sizes
- Severity: low
- Status: fixed
- Where: src/freebsd/pf/table.cr:362-376 (`fetch_into`), src/freebsd/pf/status.cr:185-199 (`interfaces`); sysctl/api.cr:338-346 (`read`: cap `capacity < 1 << 30` then doubles to 2 GiB)
- Class: resource exhaustion
- Attacker / precondition: very large pf tables or many interfaces, or a sysctl that keeps growing. Needs root or a table that someone else can fill (for example via pfsync or a large blocklist).
- Impact: the capacity follows `io.size + 16` with no upper limit. Memory use is `entries * sizeof(entry)`, and the loop repeats while the table grows between calls. Unlike `nv_ioctl` (64 MiB) and dummynet `fetch` (64 MiB), there is no cap. A sysctl read can allocate up to 2 GiB.
- Evidence: the code lines above.
- Fix: add the same 64 MiB-style cap, and a retry limit of a few rounds.
- Control: `PF.grow_capacity` (pf/device.cr) is used by `Table.fetch_into` (table.cr) and `PF.interfaces` (status.cr): at most 8 rounds and 256 MiB (`MAX_FETCH_BYTES`) per buffer, otherwise `SystemError`. sysctl `read` (sysctl/api.cr) now stops doubling at 1<<29 so the buffer never exceeds 1 GiB (it used to reach 2 GiB).
- Test: spec/pf/hardening_spec.cr "bounds list fetches by size and rounds (PF-6)" (the sysctl cap has no spec)
- Residual risk / behaviour change: a table over 256 MiB of entries (about 6M entries) now fails with SystemError. A sysctl value over 1 GiB fails with ENOMEM.

### PF-3 Transaction rollback errors are swallowed
- Severity: info
- Status: fixed
- Where: src/freebsd/pf/ruleset.cr:185
- Class: authorization / error handling
- Attacker / precondition: root caller; a failure that happens during a commit or while rolling back.
- Impact: if DIOCXROLLBACK fails, the original exception is raised but the failed rollback is silent. The inactive rule set and its ticket stay allocated until the next DIOCXBEGIN. The caller cannot tell that the cleanup failed. The active rules are unchanged, so this is not a fail-open.
- Evidence: `PF.ioctl("DIOCXROLLBACK", ..., Errno.values) rescue nil`, where `allow = Errno.values` makes every errno non-raising.
- Fix: log or attach the rollback errno to the re-raised error, or make the `rescue` narrower.
- Control: the DIOCXROLLBACK result in `Transaction#run` (ruleset.cr) is no longer discarded. A failed rollback errno is stored in the new `PF::Error#rollback_errno` (errors.cr) on the original exception, which is re-raised unchanged (same class and message).
- Test: none (needs a kernel failure of the rollback ioctl; covered only by review).
- Residual risk / behaviour change: the inactive set may still stay allocated until the next DIOCXBEGIN; callers can now detect it.

### PF-4 Default `anchor: ""` means the whole firewall
- Severity: info
- Status: fixed
- Where: src/freebsd/pf/ruleset.cr:23,30,39 (`load`, `flush`)
- Class: authorization (dangerous default)
- Attacker / precondition: a root caller that omits the `anchor:` argument, or passes an empty string from a variable that is empty because of an upstream bug.
- Impact: `PF.flush` with no arguments, or `PF.load { }` with an empty or missing anchor, replaces or empties the main rule set. The result can be an open firewall. The docs warn about this (ruleset.cr:13-15), but the function does not fail closed.
- Evidence: the default parameter `anchor : String = ""`.
- Fix: make `flush` require an explicit anchor, or add a `main: true` flag for the main rule set. At least reject `""` for `flush` unless it is explicit.
- Control: `PF.flush(anchor : String, tables = false, main = false)` (ruleset.cr): the anchor argument is required, and "" is refused with InvalidError unless `main: true`. `load`/`rules`/`anchors` keep "" as the main rule set (read paths, and `load` documented).
- Test: spec/pf/hardening_spec.cr "does not flush the main rule set unless told to (PF-4)"
- Residual risk / behaviour change: BREAKING: `PF.flush` without arguments no longer compiles, `PF.flush("")` raises. Callers must write `PF.flush("", main: true)`. I updated examples/dummynet/throttle_jail.cr, spec/pf/traffic_root_spec.cr and spec/netgraph/integration_root_spec.cr. `PF.load(anchor: "")` still replaces the whole firewall (accepted, documented).

### PF-9 Non-reentrant libc lookups
- Severity: info
- Status: fixed
- Where: src/freebsd/pf/format.cr:7,25 (`getprotobynumber`, `getprotobyname`); pf/address.cr:530-531,575-577 (`getservbyname`, `getservbyport`)
- Class: memory safety (thread-safety)
- Attacker / precondition: multithreaded use. The project builds with `-D without_mt`, so currently none.
- Impact: these functions return pointers into static buffers. Concurrent calls from several fibers/threads can overwrite the result before it is copied. The `String.new(entry.value.p_name)` copy happens right after the call, so the window is small.
- Fix: use the `_r` variants, or hold a mutex around lookups.
- Control: `PF.netdb_lock` (a Mutex, pf/device.cr) serializes `getprotobynumber`, `getprotobyname` (format.cr) and `getservbyname`, `getservbyport` (address.cr); the result is copied inside the lock.
  Update (15.2.0): already fixed (PF.netdb_lock); the residual (other code calling netdb directly) is outside this library; not changed.
- Test: none (needs concurrent threads; the project builds with -D without_mt); update (15.2.0): none
- Residual risk / behaviour change (15.2.0): other code in the process calling netdb functions directly can still race with ours.
