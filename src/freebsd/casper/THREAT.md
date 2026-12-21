# casper: security notes

Part of the library-wide [threat model and review](../../../THREAT.md), which has the threat model, the shared controls (`SafeFS`, `AtomicFile`, fail-closed defaults) and the index of all findings. Usage is in the [README](README.md).

## Summary

7 findings: 7 fixed.

| ID | Severity | Status | Finding |
|---|---|---|---|
| SBX-1 | medium | fixed | Audit helper writes caller-supplied identity and event type verbatim |
| SBX-2 | medium | fixed | Audit helper leaks the `au_open` record descriptor on any handler exception |
| SBX-3 | medium | fixed | Helper server allocates attacker-chosen sizes (up to 4 GiB per field) |
| SBX-4 | medium | fixed | Registered helpers inherit the client sockets and process descriptors of later-forked sibling helpers |
| SBX-7 | medium | fixed | Casper services are installed unrestricted unless the caller narrows them (fail-open defaults) |
| SBX-9 | low | fixed | `fileargs` opens declared files with unlimited rights and follows symlinks |
| SBX-14 | low | fixed | Several descriptors are created without close-on-exec |

## Also affected

Findings recorded under another module that touch this one:

- SBX-10 (low, fixed): Path strings reach `*at` syscalls without NUL check; no `O_NOFOLLOW`/`O_EXCL` for sandbox writes (see [src/freebsd/capsicum/THREAT.md](../capsicum/THREAT.md))

## Controls already in place

- src/freebsd/casper/pwd.cr:114-123 the Crystal `Passwd` record drops `pw_passwd`. casper/syslog.cr:103 the message is always passed as an argument to a constant "%s" format (no format-string injection).
- src/freebsd/casper/net.cr:372-384 the net limit is applied before the Casper channel is closed. The `register_*` macros close the system channel before the sandbox starts, so the sandbox cannot open further services from it.
- src/freebsd/casper/audit_helper.cr:395-396 token `kind` allow-list in the helper. The helper decodes with the type-checked `PullParser`.

## Findings

### SBX-1 Audit helper writes caller-supplied identity and event type verbatim
- Severity: medium
- Status: fixed
- Where: src/freebsd/casper/audit_helper.cr:135-140 (`Token.subject`), 242-264 (client builds uid/egid/ruid/rgid/pid/session/terminal), 163-185 (event is a client UInt16), 397-444 (helper maps tokens to `au_to_subject32` with `auid = AU_NOAUDITID`), 449-450 (`au_close(d, keep, req.event)`)
- Class: authorization / privilege and sandboxing
- Attacker / precondition: a compromised sandboxed process, or any other holder of the `Helper::Client` socket. The audit helper is the one component meant to protect the audit trail from the sandboxed process.
- Impact: the sandboxed side can write records of any BSM event type (e.g. authentication events) with any uid, pid, session and terminal address, and any text. It can therefore forge or mask security-relevant audit entries. The file comment (audit_helper.cr:54-55 "captured from the sandboxed caller so the helper writes the caller's credentials") shows the trust model is deliberate. The README does not say the trail can be forged by a compromised client.
- Evidence: the helper handler reads `tok.uid/egid/ruid/rgid/pid/session` with `not_nil!` from the request and passes them straight to libbsm. It never consults the socket peer. `req.event` is not checked against an allow-list.
- Fix: in the helper take uid/gid/pid from the peer (`getpeereid`/`LOCAL_PEERCRED` on the helper socket) and ignore the client's subject fields. Optionally restrict `event` to an allow-list given at registration (`register_audit_helper(events: [...])`). Prefix client `text` with a helper-written marker so forged and genuine records can be told apart.
- Control: `AuditHelper.write_record` (casper/audit_helper.cr) ignores the uid/egid/ruid/rgid/pid/session a client puts in a `subject` token and takes them from the kernel's record of the client process (`Procstat.process?` of the helper's parent pid, captured when the helper starts). Event numbers are checked against an allow-list before libbsm is touched: by default only the third-party user range 32768..65535 (so kernel/system events such as login cannot be forged), or exactly the list given as `register_audit_helper(events: [...])`. Tokens are shape-checked (`validate`: kind, required fields, address/terminal parse, status/retval range, text <= 4096 bytes, <= 64 tokens).
  Update (15.2.0): `AuditHelper.write_record` (casper/audit_helper.cr) now writes, before any client token, a helper-written text token `audit-helper: client-pid=<kernel pid> (kernel); text, address and terminal tokens are client claims`, and prefixes every client `text` token with the fixed marker `sandbox-client: ` (`AuditHelper.client_text`). A client that sends text starting with `audit-helper: ` still gets the client prefix, so a text token lacking the client prefix was written by the helper. The event-number allow-list and subject-from-kernel logic are unchanged. casper README updated.
- Test: spec/casper/sbx_hardening_spec.cr "allows only the user-space event range by default", "restricts to the allow-list when one is given", "validates tokens before libbsm is touched", and the fixture-driven "keeps sibling helpers apart, refuses forbidden events and oversize requests" (event-kernel / event-unlisted refused, event-listed accepted end to end through the real helper).; update (15.2.0): spec/casper/sbx_hardening_spec.cr "marks client text and opens every record with a helper-written pid token (SBX-1)" (pure marker functions; the libbsm write itself is not asserted since reading back the trail needs auditd).
- Residual risk / behaviour change (15.2.0): records now carry one extra leading text token and client text is prefixed with `sandbox-client: `, so consumers that match on the exact text must account for that. `address` and `terminal` tokens (parsed IP addresses) have no marker of their own; they are covered by the helper token's statement, and the contents remain the client's claims. A compromised client can still write arbitrary text under an allowed event number as its own pid/uid. identity, event allow-list were already done; text/address/terminal claims are now marked
### SBX-2 Audit helper leaks the `au_open` record descriptor on any handler exception
- Severity: medium
- Status: fixed
- Where: src/freebsd/casper/audit_helper.cr:386-455 (`d = LibBsm.au_open` ... `rescue ex` at 453)
- Class: resource exhaustion
- Attacker / precondition: a sandboxed client that can send a well-formed nvlist request with a subject token missing a field.
- Impact: the exception path never calls `au_close(d)`. Libbsm keeps a small fixed table of open record descriptors: `MAX_AUDIT_RECORDS` is 20 (/usr/include/bsm/audit.h:45). That the table is what `au_open` allocates from is recalled from libbsm, not verified (the openbsm source is not on this host). If so, about 20 malformed requests make `au_open` fail permanently ("au_open failed") and audit writes are denied until the helper restarts.
- Evidence: the `rescue` at 453 returns a `Response` but sits outside the `if d == -1 ... else` block that owns `d`. `tok.uid.not_nil!` (402-407), `tok.status.not_nil!.to_u8` (442), `.to_i32` and `.to_u32` conversions all raise on missing or out-of-range client data. The Token decoder (114-127) reads every field with `read_*?`, so absent fields are decoded as nil without error.
- Fix: `begin ... ensure LibBsm.au_close(d, AU_TO_NO_WRITE, 0) unless closed` around the loop, or validate all tokens before `au_open`.
- Control: `write_record` (audit_helper.cr) validates all tokens before `au_open`, and the descriptor is closed in an `ensure` (`au_close(d, AU_TO_NO_WRITE, 0)` unless the record was closed normally), so no exception path leaks it. Missing fields can no longer reach `not_nil!`.
- Test: "validates tokens before libbsm is touched" (missing text/retval/status are refused before au_open). The leak itself (MAX_AUDIT_RECORDS) was not reproduced; the finding's mechanism was confirmed by reading the code (rescue outside the block that owns `d`).
- Residual risk / behaviour change: a malformed request now returns `ok: false` with a validation message instead of a generic exception message.

### SBX-3 Helper server allocates attacker-chosen sizes (up to 4 GiB per field)
- Severity: medium
- Status: fixed
- Where: src/freebsd/casper/helper.cr:524-533 (`Bytes.new(op_size)` at 527, `Bytes.new(payload_size)` at 531, both from a UInt32 read off the socket). Same pattern: casper/audit_helper.cr:186-189 (`Array(Token).new(count)` with `count` from the client, up to Int32::MAX elements).
- Class: memory safety / resource exhaustion
- Attacker / precondition: the (less trusted, sandboxed) client side of any `Casper::Helper` including `register_audit_helper` and the `helper` directive.
- Impact: a single 8-byte header makes the privileged helper allocate up to 4 GiB twice (or a multi-hundred-GiB token array), ending in memory exhaustion or the Crystal "Out of memory" abort. The helper dies, and audit or whatever service it provides is gone. There is no per-request limit, unlike `Privsep::Wire` (max_frame).
- Evidence: the `serve` loop reads `op_size`/`payload_size` and calls `Bytes.new` before reading any data.
- Fix: add `max_op` (e.g. 256) and `max_payload` (e.g. 1 MiB, configurable) to `Server`, and raise before allocating. In the audit request cap `count` (e.g. 64) before `Array.new`.
- Control: `Helper::Server#serve` (casper/helper.cr) raises `IO::Error` before allocating when the op header exceeds `max_op` (default 256) or the payload header exceeds `max_payload` (default 1 MiB); both are settable properties on the server. The helper then exits (fail closed). `AuditHelper::Request` rejects a token `count` above 64 before `Array.new`.
- Test: "refuses an oversized op header before allocating it", "refuses an oversized payload header before allocating it", "still serves normal requests and honours a raised max_payload", "refuses a request that announces a huge token count without allocating it", fixture `oversize=refused`.
- Residual risk / behaviour change: helpers that legitimately receive payloads over 1 MiB must set `server.max_payload = ...` inside the helper block. The client side does not bound the helper's reply size (the helper is the trusted end).

### SBX-4 Registered helpers inherit the client sockets and process descriptors of later-forked sibling helpers
- Severity: medium
- Status: fixed
- Where: src/freebsd/casper/helper.cr:226-268 (`register` macro: the `pdfork` block at 244-252 only closes its own `fds[0]`; the parent stores `client_fds[name]` and `pds << pd` at 254-256 before `previous_def` forks the next helper)
- Class: privilege and sandboxing (fd leak across fork)
- Attacker / precondition: a compromised helper process. For example, `audit_helper` is registered first, so it is forked last (the `main_user_code` chain runs the last-registered override first) and inherits the client socket and the process descriptor of every helper declared after it.
- Impact: a compromised helper can talk to sibling helpers as their client and `pdkill` them. This contradicts the isolation the Sandbox/Privsep docs describe (privsep/README.md:128-131 "Helpers ... are not reachable from children"). That sentence holds for privsep children (`Helper.detach!`, helper.cr:152-158) but not between helpers.
- Evidence: no `detach!`-style closing of `@@client_fds` / `@@pds` inside the helper's pdfork block; `client_fds`/`pds` are class-level Hashes populated before the next fork. The pre-fork sockets are `SOCK_STREAM` without CLOEXEC, but that does not matter without exec.
- Fix: in the pdfork block close every fd in `client_fds.values` and every `pds` entry before running the helper body (the same sequence as `Helper.detach!`, but keeping `helper_fds[name]`).
- Control: each helper's pdfork block (casper/helper.cr, `register` macro) calls the new `Helper.close_siblings!` first, closing the client sockets and process descriptors of the helpers forked earlier in the chain that it inherited (same sequence `detach!` now shares).
- Test: fixture-driven "keeps sibling helpers apart..." (`sockets-one=1`, `sockets-two=1`: each helper has exactly its own socket; before the fix the later-forked one saw its siblings' client sockets too).
- Residual risk / behaviour change: none.

### SBX-7 Casper services are installed unrestricted unless the caller narrows them (fail-open defaults)
- Severity: medium
- Status: fixed
- Where: src/freebsd/casper/sysctl.cr:125-130 (`install_sysctl!`) and 148-160 (`register_sysctl` with no block); casper/pwd.cr:149-154, 172-184; casper/grp.cr:140-170; casper/net.cr:342-347; casper/syslog.cr:159-167; sandbox/define.cr:508-516 (`sysctl`, `pwd`, `grp` directives without a block); sandbox/README.md:93
- Class: privilege and sandboxing
- Attacker / precondition: the program declares `sysctl`, `pwd`, `grp` (or calls `install_*!`) without a `limit` block; the process then runs a compromised sandboxed body. The Casper daemon (`casperd`) runs with the privileges of the process that called `cap_init`, which is often root, since the sandbox is entered after the privilege drop.
- Impact: for `system.sysctl` the sandboxed code can read and write any sysctl (kern.*, security.*, net.*) via `Service::Sysctl#set_bytes` (sysctl.cr:69-81). `system.pwd` and `system.grp` expose the whole user and group database. `system.syslog` allows any `ident` and facility (see SBX-16). The wrappers and the Sandbox README present these as "lookups" and do not warn that the default is unrestricted.
- Evidence: `register_sysctl` only calls `limit` when the caller's block does (153-155); nothing refuses an unlimited service or forces a default-deny limit.
- Fix: make the block mandatory for `sysctl` (and `limit_users`/`limit_groups` for pwd/grp), or apply a default-deny limit (`limit({} of String => Mode)` plus an explicit allow-list) and require `unrestricted: true` to opt out. Note the Crystal `Passwd` record already omits `pw_passwd`, but the C struct returned by casperd still contains it.
- Control: `register_sysctl`, `register_pwd`, `register_grp` (casper/sysctl.cr, pwd.cr, grp.cr) take `unrestricted = false`. Without a block (and without `unrestricted: true`) it is a compile error; with a block the service must report `limited?` (set by `Sysctl#limit`, `Pwd#limit_users`, `Grp#limit_groups`, via `Service#mark_limited!` in service.cr) or startup raises. The Sandbox `pwd`/`grp`/`sysctl` directives forward `unrestricted:` (sandbox/define.cr). `register_net` already requires a policy. README text for the directives corrected.
- Test: spec/casper/sbx_hardening_spec.cr "marks a service limited only once a limit was applied", "refuses to compile register_pwd/grp/sysctl without a block or unrestricted: true", "compiles when the caller says unrestricted: true or narrows in a block".
- Residual risk / behaviour change: BREAKING for callers using these three without narrowing (compile error / startup raise); fix is a `limit*` call or `unrestricted: true`. `limit_cmds`/`limit_fields` alone do not count as narrowing. `system.syslog` has no limit API (see SBX-16). The C struct from casperd still carries `pw_passwd`; only the Crystal record drops it.

### SBX-9 `fileargs` opens declared files with unlimited rights and follows symlinks
- Severity: low
- Status: fixed
- Where: src/freebsd/casper/fileargs.cr:86-87 and 103-104 (`rightsp` is a null pointer, the comment at 14 says "pass nil for all rights"), 80-83 (`flags` default 0, no `O_NOFOLLOW`/`O_NONBLOCK`)
- Class: privilege and sandboxing / filesystem (symlink)
- Attacker / precondition: a compromised sandboxed body; for the symlink part, a local user who can replace a declared path in a directory they control.
- Impact: every fd obtained from `fileargs_open` carries all rights (fchmod/fchown/mmap with exec on a read-only fd), although only read and fstat are typically needed. If a declared path lives in a world-writable directory (e.g. `/var/tmp/app.conf`), the root helper's `open(2)` follows a planted symlink and hands the sandbox a descriptor for the target. This was not tested; the exact-match enforcement is inside libcap_fileargs, which I did not review.
- Evidence: `build_argv`/`create` expose no rights parameter.
- Fix: add a `rights:` parameter and pass a `cap_rights_t` limited to read/seek/fstat by default; document `O_NOFOLLOW` in `flags` for paths under writable directories.
- Control: `FileArgs.create`/`install_fileargs!`/`register_fileargs` (casper/fileargs.cr) pass a `cap_rights_t` to libcap_fileargs. Default: read, seek, fstat, fcntl, event, mmap (+write when `flags` open for writing). `rights:` chooses a set; `unlimited_rights: true` restores all rights. Doc says to add `LibC::O_NOFOLLOW` to `flags` for paths in writable directories.
  Update (15.2.0): `Service::FileArgs.create` (both overloads), `Casper.install_fileargs!` and the `register_fileargs` macro (and the sandbox DSL `fileargs`) add `O_NOFOLLOW` to the open flags by default; `follow_symlinks: true` opts out. The option applies to the whole declaration (libcap_fileargs has one flag set for all paths), so legitimate links (`/etc/localtime`, a linked `/etc/resolv.conf`) go into a separate service with `follow_symlinks: true`. Documented in fileargs.cr, casper README and examples/casper/fileargs.cr.
- Test: "limits the descriptors it hands out to read-only rights by default" (includes fchmod(2) failing), "can be asked for explicit rights or for none (old behaviour)".; update (15.2.0): spec/casper/sbx_hardening_spec.cr "does not follow a symlink in a declared path unless follow_symlinks: true (SBX-9)"
- Residual risk / behaviour change (15.2.0): BREAKING: a declared path that is a symlink can no longer be opened until `follow_symlinks: true` is given. Opt-in is per call, not per path. `lstat`/`realpath` through the helper are unchanged (they never opened the target).
### SBX-14 Several descriptors are created without close-on-exec
- Severity: low
- Status: fixed
- Where: src/freebsd/casper/helper.cr:240 and 361 (`socketpair(AF_UNIX, SOCK_STREAM, ...)` without `SOCK_CLOEXEC`); src/freebsd/capsicum/process_descriptor.cr:183-195 (`cloexec` defaults to false, so every `ProcessDescriptor` including privsep children at supervisor.cr:84 and helper pds are inheritable)
- Class: privilege and sandboxing (fd leak across exec)
- Attacker / precondition: the program runs `Process.run`/`exec` (for example before `cap_enter`) and the child is less trusted.
- Impact: such a child inherits the helper socket (it can then impersonate the client of the privileged helper, see SBX-1/3) and the process descriptor of helper or privsep children (it can `pdkill` them). Crystal's own sockets and files are CLOEXEC; these library-created ones are not.
- Evidence: flags in the cited calls.
- Fix: pass `SOCK_CLOEXEC` and `cloexec: true`; pdfork'd children do not need the descriptors to survive an exec.
- Control: the two helper socketpairs (casper/helper.cr) use `SOCK_STREAM|SOCK_CLOEXEC`; `Capsicum.pdfork` (capsicum/process_descriptor.cr) now defaults `cloexec: true` (so privsep children, helper pds and `Jail` unchanged-explicit callers are not inheritable by an exec'd program).
- Test: spec/capsicum/sbx_hardening_spec.cr "creates process descriptors close-on-exec by default", "still allows an inheritable process descriptor with cloexec: false". The socketpair flag is covered only by reading (no exec'd probe).
- Residual risk / behaviour change: a caller that passed a pdfork descriptor to an exec'd program without `cloexec:` must now pass `cloexec: false`.
