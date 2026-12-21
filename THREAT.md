# Threat model and security review

Scope: every file of `src/`, `examples/`, the CI workflows and the build files of
freebsd.cr (v15.1.42, reviewed 2026-12-21). This document has three parts: the
threat model, the review findings (what was found, where, how it was verified), and
the controls (what the library now does about each finding). Findings are tracked by ID;
a finding's `Status` line says whether it is open, fixed (with where the control lives)
or accepted (with the reason).

## Threat model

freebsd.cr is a library. It runs inside its caller's process, usually as root, to
manage jails, VMs, file systems, firewalls and packages. It has no network listener of
its own, so the attackers are the sources of the data and the files it is given.

Assets: the host (root), the data of other jails and VMs, secrets that pass through
the library (WireGuard and OpenVPN keys, password hashes, host keys, VNC passwords,
cloud-init seeds), the integrity of configuration files it writes (`/etc/rc.conf`,
`fstab`, `master.passwd`, `loader.conf`, `unbound.conf`, pf rules) and of the audit trail.

Actors and trust boundaries:

| Boundary | Trusted side | Untrusted side |
|---|---|---|
| Caller input | the library | strings, paths, names and numbers the caller got from users, tenants or a network |
| Guest or jail file systems | the host | a mounted guest disk or jail root (`root:` prefixes, `CloudInit.rearm`, `Users`, `RC`, OCI bundles): the guest controls every symlink, name and file in it |
| Bundles and images | the host | OCI `config.json`, release images and mirrors, archives, ZFS send streams, pool metadata on disks |
| Kernel and daemons | the library | replies from the kernel (nvlist, netlink, sysctl) and from devd, unbound and pkg are trusted for form but not for sizes and strings |
| Sandboxed children | the main process | privsep and casper children and helpers after `cap_enter`: a compromised child must not forge audit records, exhaust the main process or reach its siblings |
| Local users | root | other local users who can write to a directory the library writes in (`/tmp`, shared state roots) |

Out of scope: a malicious root caller (the library does what root asks), kernel
bugs, and the confidentiality of memory against a root-level debugger.

Classes of weakness checked: symlink and hardlink following, check-then-use races,
non-exclusive temporary files, path traversal, shell and process execution (`PATH`,
argument injection), privilege dropping and descriptor inheritance, memory safety at
the C boundary (sizes, overflows, struct layouts, NUL bytes), parsing of untrusted
input, injection into generated configuration, TLS, redirects and checksums, secret
handling, resource exhaustion, and fail-open defaults.

Review method: eight reviewers each read every file of their area and the README claims,
and checked each finding against the code (and, where stated, a small experiment). They
did not run the library against the system, so findings marked unverified in their
`Evidence` or the `Not reviewed / limits` sections rest on reading code and man pages.

## Controls

The fixes follow a small set of rules, so a reader can check a module against them.

1. **One file layer for untrusted locations.** `FreeBSD::SafeFS` (src/freebsd/safe_fs.cr) is the only
   code that touches files below a root the library does not own. It walks paths one component at a
   time with `openat(2)` on directory descriptors; with `root:` it never leaves the root (`..` and
   empty components are refused), by default follows no symlink (`Resolve::NoFollow`, or `Beneath`
   for links that stay inside), never follows the last component, creates files `O_EXCL|O_NOFOLLOW`,
   sets mode and owner through the descriptor, removes trees without following links or leaving the
   file system, and reads regular files only, with a size cap and without blocking on FIFOs.
   `FreeBSD::AtomicFile` (rc.conf, fstab, loader.conf, unbound, cloud-init seeds, OCI state) is built
   on it and adds change detection, `fsync` of file and directory, and exact mode/owner handling.
2. **Refuse, do not guess.** A symlink, a non-regular file, a NUL byte, `..` or an out-of-range value
   raises a typed error. A NUL byte in a string given to C would end it early, so every module that
   builds C strings from caller input checks for it.
3. **Secure defaults with an explicit opt-out.** Where a safe default changed behaviour, there is a
   named parameter to get the old one back (`follow_symlinks:`, `trusted_stream:`, `Policy.trusted`,
   `allow_empty_password:`, `unrestricted:`, `insecure:`, `cloexec: false`, `path: true`, ...). The
   opt-outs are the places to review in a caller.
4. **Fail closed.** Services that used to start unrestricted (Casper sysctl/pwd/grp), OCI bundles
   asking for host privileges, pool imports that mounted at stored mountpoints, ZFS streams that set
   properties, and unauthenticated control channels now need an explicit statement.
5. **Descriptors do not leak.** Privileged sockets and descriptors are created `CLOEXEC`; launchers close
   or mark descriptors for the commands they start; received descriptors are closed after their
   handler.
6. **Parsers bound their input.** Counts taken from a record are checked against the bytes remaining
   before anything is allocated, replies and lines have size caps, waits have deadlines, and parse
   problems raise the module's parse error rather than overflow or run out of memory.
7. **Privilege changes are checked.** `Privdrop.drop` verifies its own result; the environment scrub
   covers the whole `LD_*` family; a sandboxed child cannot choose the identity it is audited under.
8. **Secrets.** Key and password handling is documented where memory cannot be wiped (Crystal strings,
   libnv copies); files that hold secrets are created 0600 and a key file that others can read is refused.
9. **Every control has a test that runs the attack.** Each finding's `Test` line names the spec. Specs
   that need root, a pool or a live kernel are marked, and are the first place to look after a kernel
   upgrade.

### Residual risks

These findings are partly fixed or accepted: the reason is in the table, and the full text under the
finding.

| ID | Severity | Status | What remains |
|---|---|---|---|
| CORE-1 | low | partly-fixed | executing a script of an untrusted root on the host is accepted (documented), not prevented. |
| CORE-7 | low | partly-fixed | libutil internals (whether pw_copy closes the temp fd on its error path) could not be verified, /usr/src is absent. Multi-file operations stay several separate edits (not a transaction). A partially created home is left if skeleton copying fails after the d... |
| CORE-11 | medium | partly-fixed | the `text`, `address` and `terminal` contents are still the sandboxed client's claims (no helper-written marker prefix was added); a compromised client can still write any text under an allowed event number, as its own pid/uid. Default events outside 32768.... |
| SBX-2 | low | partly-fixed | no inherited-descriptor sweep before `cap_enter` was added. A safe one needs a snapshot of the descriptors that existed at process start (the runtime's own kqueue/pipes are created later and fd numbers get reused), which cannot be done reliably inside `defi... |
| SBX-9 | low | partly-fixed | symlinks in declared paths are still followed by default (defaulting to O_NOFOLLOW would break `/etc/localtime`-style declared symlinks); opt-in only. Callers that wrote through a fileargs fd must keep `flags` writable (write is then granted) but lose fchmo... |
| SBX-10 | low | partly-fixed | heap copies remain: the `Frame` payload `.dup` and decoded `Bytes` on the receive side, the `Codec.encode` result `Bytes`, and anything the File had already buffered before `Secret.read` (pass a fresh IO). `mlock` stays best effort by default (`locked?`). |
| SBX-12 | info | partly-fixed | `:mmap_x` alone now also grants mmap and seek (as the C macro does). A compromised body can still log under any ident/facility through `Service::Syslog` (no limit API in libcap_syslog) and helper exception messages still reach the client verbatim (documente... |
| NET-1 | low | partly-fixed | `WireGuard::Key` / `KeyDirection` keep their own copies, `Key#to_slice` dup, `Base64.decode` results and the config text in a Crystal String are not wiped (Crystal strings cannot be wiped reliably). The wiper reads libnv's pointer via `nvlist_get_binary`; u... |
| NET-4 | info | partly-fixed | requests still block the runtime thread (blocking socket); only the monitor uses the event loop. Truncation detection is unverified against the kernel. |
| NET-9 | info | partly-fixed | `Net.create(kind)` with an untrusted kind can still load any `if_*` module (root only); accepted, callers must allow-list. `Netgraph.node?(path)` still takes real paths by design. |
| NET-10 | low | accepted | a process that forks without calling PF.close leaks the fd to the child. No `fork_safe!` added. |
| PF-6 | info | partly-fixed | any writable OID can still be set by a root caller. The NUL terminator is new on the wire for string OIDs: root specs for string OIDs were not run here and should be run in the VM. |
| FS-1 | low | partly-fixed | a device that holds a mounted UFS, swap or other non-ZFS data is not detected (zpool_in_use only reads ZFS labels). `create` can newly raise `BusyError` for devices with an exported pool label; use `force: true`. |
| FS-6 | low | partly-fixed | the empty window between clear and add remains (the kernel has no swap call); callers should define rulesets before the jails using them start. `replace` can now raise `RestoreError` (a subclass of `Devfs::Error`). |
| FS-7 | low | partly-fixed | path-based `get`/`set`/`ExtAttr`/`ACL.get/set` with `follow: true` still resolve the path per call: for untrusted trees use the fd form (`File.open` then pass the IO) as documented; `follow: false` variants stay path-based (a symlink cannot be opened). `Fil... |
| FS-8 | info | partly-fixed | in multi-threaded builds an unclosed handle leaks until process exit. |
| JAIL-1 | medium | partly-fixed | the final `nmount(2)` still resolves its path by name, so there is a small window between the guard and the mount (not atomic). Needs an attacker who can write into the rootfs or a shared volume concurrently. A nested destination below a read-only volume th... |
| JAIL-3 | medium | partly-fixed | `/dev/vmmctl`, which libvmmapi may open internally, is not reachable from Crystal and is not marked; a bhyve started with `Process.new` still inherits any other non-CLOEXEC descriptor of the parent (Crystal cannot close others). In `fork` mode the in-jail C... |
| JAIL-6 | info | accepted | jid reuse needs a wraparound; descriptor handles (`Jail.open`) remain the recommended long-lived form. |
| JAIL-17 | low | partly-fixed | `bootstrap!` no longer passes e.g. `SSL_CERT_FILE`/custom variables to the stub (add them via `env_passthrough`). `Pkg.init` is opt-in (default keeps the environment) so a root caller with an untrusted environment must pass `sanitize_env: true`; `Pkg.ensure... |
| PKG-13 | info | accepted | an untrusted option name gives config-level code/file loading; callers must not forward untrusted names. |
| PKG-17 | low | partly-fixed | `UserData#warnings` has additional entries (a spec that expected an empty list for a `type: text` chpasswd user was adjusted). Passwords/keys still sit in the ISO in clear text when the caller chooses so, and Strings/the crypt buffer are not zeroized (not d... |
| PKG-18 | info | accepted | an untrusted value in these fields is root code execution in the guest; by design. |
| SYS-1 | info | accepted | the check-then-use race on `event.path` remains for callers that act on it. |

## Summary

1 high, 28 medium, 61 low, 25 info (115 findings).

Status after the hardening release: 87 fixed, 20 partly-fixed, 6 accepted, 2 not-applicable.

| ID | Severity | Finding | Status |
|---|---|---|---|
| PKG-1 | high | `CloudInit.rearm` follows symlinks inside a mounted (guest-controlled) root | fixed |
| CORE-1 | medium | `delete_user(remove_home: true)` can recursively delete outside the home (".." and non-canonical hom | fixed |
| CORE-2 | medium | `make_home` and `remove_home` follow symlinks inside an untrusted `root:` prefix (jail or mounted di | fixed |
| CORE-4 | medium | `AtomicFile.write_if_changed`: symlink/hardlink/metadata handling, no O_EXCL, no fsync, TOCTOU | fixed |
| CORE-7 | medium | `release` downloader: unbounded body, https->http redirect downgrade, checksum from same channel, pr | fixed |
| SBX-1 | medium | Audit helper writes caller-supplied identity and event type verbatim | partly-fixed |
| SBX-2 | medium | Audit helper leaks the `au_open` record descriptor on any handler exception | fixed |
| SBX-3 | medium | Helper server allocates attacker-chosen sizes (up to 4 GiB per field) | fixed |
| SBX-4 | medium | Registered helpers inherit the client sockets and process descriptors of later-forked sibling helper | fixed |
| SBX-5 | medium | A malformed supervisor CONTROL frame kills the supervisor reader instead of trapping (fail open) | fixed |
| SBX-6 | medium | A peer that sends calls but never reads replies makes the server accumulate blocked fibers and buffe | fixed |
| SBX-7 | medium | Casper services are installed unrestricted unless the caller narrows them (fail-open defaults) | fixed |
| NET-1 | medium | Long-lived privileged sockets are created without CLOEXEC and leak into exec'd children | fixed |
| FS-3 | medium | ZFS.receive mounts what an untrusted send stream says (default `mount: true`), with stream propertie | fixed |
| FS-4 | medium | Pool.import (and importable) trust pool metadata from disks and mount by default | fixed |
| JAIL-1 | medium | OCI config.json can grant itself any host privilege (no policy layer) | fixed |
| JAIL-2 | medium | Mount point symlink check can be bypassed (nested mounts, race); README claim is too strong | partly-fixed |
| JAIL-3 | medium | OCI create rollback (and id reuse) destroys a foreign jail, its mounts and its rctl rules | fixed |
| JAIL-4 | medium | Cpuset list parsing allocates the whole range before validating it (untrusted `cpu.cpus`) | fixed |
| JAIL-5 | medium | Jailed child (and bhyve) inherit every non-CLOEXEC fd of the parent; libvmmapi's fds are such | partly-fixed |
| JAIL-6 | medium | Jailed process stays in the caller's session with the caller's controlling terminal (TIOCSTI), host  | partly-fixed |
| JAIL-7 | medium | bhyve VNC password (and other secrets) are placed on the bhyve command line | fixed |
| PKG-2 | medium | `Seed#write_file` writes secrets through a predictable, follow-symlink temp file with default (world | fixed |
| PKG-3 | medium | HTTP downloader follows https -> http redirects, and the checksum travels over the same channel | fixed |
| PKG-4 | medium | `.part` file opened with follow-symlink/truncate, resume trusts the existing part; verified file re- | fixed |
| PKG-6 | medium | `archive_read_support_filter_all` enables external-program decompressors (PATH lookup) for untrusted | fixed |
| PKG-9 | medium | `Pkg::Event::Kind` (`PkgEventT`) does not match pkg.h of the installed libpkg | fixed |
| PKG-10 | medium | `Pkg::Event` payload accessors do not check the kind and several offsets are wrong | fixed |
| SYS-1 | medium | BSM exec-args/env token pre-allocates an array of attacker-chosen size | fixed |
| CORE-3 | low | skel copy follows symlinks and copies file content; ownership applied after a non-atomic copy | fixed |
| CORE-5 | low | `RC::Conf.set` etc. accept arbitrary file paths and `..` (path traversal through `file:`/`root:`) | fixed |
| CORE-6 | low | `RC::Service` reads and trusts script text from the (possibly untrusted) root to decide enablement;  | partly-fixed |
| CORE-8 | low | cloud-init seed/rearm: predictable temp name, symlink-following writes/deletes, secrets in seed | fixed |
| CORE-9 | low | Users: password hashes/plain passwords handled as ordinary Strings, and accepted unvalidated | fixed |
| CORE-10 | low | Users: libutil fd and error handling details | partly-fixed |
| CORE-11 | low | CI workflows: floating third-party action tags, no job permissions on the spec workflow, un-pinned t | fixed |
| CORE-12 | low | Examples that are copied as templates contain `/tmp` privileged-open and log-injection patterns | fixed |
| CORE-13 | low | `Privdrop::Env.scrub` list is incomplete | fixed |
| SBX-8 | low | No inherited-fd sweep before `cap_enter`; `open` directive hands out full-rights fds by default | partly-fixed |
| SBX-9 | low | `fileargs` opens declared files with unlimited rights and follows symlinks | partly-fixed |
| SBX-10 | low | Path strings reach `*at` syscalls without NUL check; no `O_NOFOLLOW`/`O_EXCL` for sandbox writes | fixed |
| SBX-11 | low | `Privsep::Secret` hygiene has gaps that contradict its stated guarantees | partly-fixed |
| SBX-12 | low | `Privdrop.drop` is not self-checking; `Env.scrub` is an incomplete denylist applied after setuid | fixed |
| SBX-13 | low | Strings chosen by a child flow unsanitised into main's stderr and the audit record | fixed |
| SBX-14 | low | Several descriptors are created without close-on-exec | fixed |
| SBX-15 | low | Descriptors received from a peer are closed only by finalizers (unconfirmed accumulation) | fixed |
| NET-2 | low | Routes#apply rollback deletes replaced routes instead of restoring them | fixed |
| NET-3 | low | Key material survives in unwiped heap copies; README implies the caller can wipe it | partly-fixed |
| NET-4 | low | Netgraph reply handling trusts the next message on the control socket and has no wait bound | fixed |
| NET-5 | low | Cipher "none" is accepted from strings, silently producing an unencrypted data channel | fixed |
| NET-6 | low | Public `IPAddress.new` does not validate byte length against the family | fixed |
| PF-1 | low | Embedded NUL accepted in rule strings and in IP text (validation/kernel mismatch) | fixed |
| PF-2 | low | Anchor names: only the leading '/' is rejected, '..' and '//' pass | fixed |
| PF-5 | low | The /dev/pf descriptor outlives privilege drops and is inherited by fork() children | accepted |
| PF-6 | low | Unbounded growth loops driven by kernel-reported sizes | fixed |
| FS-1 | low | Fstab#write inherits all AtomicFile weaknesses (symlink replaced, no fsync, non-exclusive temp, path | fixed |
| FS-2 | low | Fstab entries: vfstype, options and `#` are written unescaped (line/field injection) | fixed |
| FS-5 | low | Pool.create skips the in-use / mounted-device checks that zpool(8) performs | partly-fixed |
| FS-6 | low | Devfs rulesets are replaced non-atomically and rollback failure is swallowed (fail-open window) | partly-fixed |
| FS-7 | low | Path-based operations follow symlinks by default and use check-then-use (ACL, ExtAttr, FileFlags, Mo | partly-fixed |
| FS-8 | low | Embedded NUL bytes silently truncate strings passed to C | fixed |
| FS-9 | low | BE: only `create` validates names; `snapshot_path` and `import` accept arbitrary datasets/streams | fixed |
| JAIL-8 | low | bhyve error output is buffered without a limit | fixed |
| JAIL-9 | low | VM name beginning with `-` becomes an option of bhyve/bhyveload | fixed |
| JAIL-10 | low | `Spec#host_mounts` joins the mount point without normalising `..` | fixed |
| JAIL-11 | low | `Rctl.load_conf(replace: true)` removes all limits first and swallows errors when restoring | fixed |
| JAIL-12 | low | Throttle pipe numbers are chosen without a lock | fixed |
| JAIL-13 | low | OCI tmpfs size can wrap to 0 (unlimited); other numeric conversions | fixed |
| JAIL-14 | low | OCI runtime state root: no check of owner or mode of an existing root; unbounded read of config.json | fixed |
| JAIL-15 | low | `Runtime#alive?` fails open when the jail's process list cannot be read | fixed |
| JAIL-17 | low | MAC bsdextended rule DSL passes some strings through unvalidated | fixed |
| PKG-5 | low | Unbounded downloads and bodies, and no overall deadline | fixed |
| PKG-7 | low | `Archive::Entry.from_handle` can raise `ArgumentError` on crafted headers | fixed |
| PKG-11 | low | Exceptions from the user's event callback unwind through libpkg frames | fixed |
| PKG-12 | low | `Pkg.bootstrap!` and `Pkg.init` inherit the caller's environment; libpkg lets the environment overri | partly-fixed |
| PKG-14 | low | Raw `Unbound::Record.new` allows a backslash that breaks out of the single-quoted `local-data:` stri | fixed |
| PKG-15 | low | `Unbound::Control` over TCP is plaintext unless a context is given, and the TLS client does no hostn | fixed |
| PKG-17 | low | Plaintext passwords and private host keys are placed in the seed ISO; not zeroized; no warning for ` | partly-fixed |
| SYS-2 | low | Time fields and other conversions in BSM headers raise non-ParseError exceptions | fixed |
| SYS-3 | low | Audit text tokens are built by concatenation with no escaping (forgeable fields) | fixed |
| SYS-4 | low | Audit commit errors are ignored (silent loss of audit records) | fixed |
| SYS-5 | low | Reaper.kill / pids / terminate_all act on the nearest reaper even when the caller is not one | fixed |
| SYS-6 | low | Reaper.reap collects every zombie child, including children Crystal is still waiting for | accepted |
| SYS-7 | low | Kld.load passes the name straight to kldload(2); a path loads any file | fixed |
| SYS-8 | low | Raw LibC path calls do not reject embedded NUL in the String | fixed |
| SYS-9 | low | Kqueue#watch_vnode(path) opens blocking and follows symlinks by default | fixed |
| SYS-10 | low | procstat memory_map trusts a hard-coded kinfo_vmentry size | fixed |
| SYS-11 | low | Procstat::Process detail calls act on a stored pid (pid reuse) | fixed |
| SYS-12 | low | devd client: unbounded line buffer, last-value-wins field parsing | fixed |
| SYS-13 | low | LoaderConf reads and replaces files by path (inherits the AtomicFile weaknesses) | fixed |
| CORE-14 | info | `Process.run` sites (pkg, chroot, bhyve): classification note | not-applicable |
| CORE-15 | info | HTTP client in `release/` does not cap redirects/headers per host and keeps no cookie jar (info), re | not-applicable |
| SBX-16 | info | Smaller items | partly-fixed |
| NET-7 | info | WireGuard config loaders read a key file without checking mode, ownership or symlinks | fixed |
| NET-8 | info | Netlink requests block the runtime thread and ignore truncated datagrams | partly-fixed |
| NET-9 | info | Caller-controlled strings reach kernel module loading and netgraph paths without validation | partly-fixed |
| NET-10 | info | Vnet.open forks the Crystal process directly | fixed |
| NET-11 | info | pfsync state synchronisation has no authentication (documentation) | fixed |
| PF-3 | info | Transaction rollback errors are swallowed | fixed |
| PF-4 | info | Default `anchor: ""` means the whole firewall | fixed |
| PF-7 | info | Dummynet raw socket created without close-on-exec | fixed |
| PF-8 | info | Dummynet reply parsing trusts kernel-supplied C strings | fixed |
| PF-9 | info | Non-reentrant libc lookups | fixed |
| PF-10 | info | sysctl.set takes any name and an unterminated string | partly-fixed |
| FS-10 | info | Mount::Spec accepts no nosuid/noexec defaults and relative `from` | fixed |
| FS-11 | info | Pool::features walks a global table one entry past its end | fixed |
| FS-12 | info | Kernel/library-supplied counts and nested nvlists are trusted without limits | fixed |
| FS-13 | info | libzfs/libbe handles are released by GC finalizers without the lock | partly-fixed |
| JAIL-16 | info | Jail handles by jid are reused across removal (spawn/remove/update by number) | accepted |
| PKG-8 | info | Entry fields are raw and unsanitised, and carry setuid bits (informational, for consumers) | fixed |
| PKG-13 | info | Documentation of `ForceMissing` flags is wrong in a security-relevant way | fixed |
| PKG-16 | info | `Unbound::Config#option` accepts any server option, including file/code loading ones | accepted |
| PKG-18 | info | Unvalidated values forwarded to nuageinit (sudo/doas rule bodies, user and file names) | accepted |
| SYS-14 | info | Inotify events report a path string, not the object that was watched | accepted |
| SYS-15 | info | Kqueue max event count and fiber polling have no upper bound (callers only) | fixed |

## Core: users, rc, atomic_file, release client, examples, CI, cross-cutting sweep

Scope: src/freebsd/users/, users.cr, rc/, rc.cr, atomic_file.cr, src/freebsd.cr, shard.yml, Makefile, .github/workflows/, examples/, plus a cross-cutting sweep of all of src/ (call-site classification at the end of the findings). Read-only; nothing was executed except grep, reading stdlib source and a regex check by reasoning.

### Controls already in place
- src/freebsd/users/records.cr:88 `validate_name!` anchors with `\A...\z`, max 32 chars, first char not `-`.
- src/freebsd/users/records.cr:94 `validate_field!` rejects `:`, newline, NUL in password/class/gecos/home/shell (called from `User#to_line`, records.cr:22, and `Group#to_line`, records.cr:63) so master.passwd/group line injection is blocked on every write path.
- src/freebsd/users/records.cr:60-66 group members are validated as names before being joined with `,`.
- src/freebsd/users/database.cr:340 `id!` bounds uid/gid to 0...UInt32::MAX; parser.cr:55 rejects id 0xFFFFFFFF and non-numeric ids.
- src/freebsd/users/database.cr:381-403, 413-436 all edits go through libutil (`pw_tmp`/`pw_copy`/`pw_mkdb`, `gr_*`), so file modes, the temp file, and the pwd_mkdb run (absolute path inside libutil) are libutil's, not hand-rolled. Records are rebuilt as text and parsed by libutil `pw_scan`/`gr_scan` (lib_users.cr:2-4, database.cr:464-474), so no `struct passwd` layout is mirrored.
- src/freebsd/users/database.cr:446-456 non-blocking `flock` on master.passwd/group (`LOCK_EX|LOCK_NB`), no libutil `errx`; Crystal opens with O_CLOEXEC; failure maps to `LockedError`/`PermissionError`. Writes fail closed for non-root (master.passwd is 0600 so `File.new(path,"r")` raises EACCES -> `PermissionError`).
- src/freebsd/users/database.cr:379,411 process-wide Mutex around libutil global state.
- src/freebsd/users/database.cr:393/394,425/426 `ensure` frees the scanned records (`LibC.free`), closes the lock fd and calls `pw_fini`/`gr_fini`.
- src/freebsd/users/database.cr:367,369 home ownership uses `follow_symlinks: false` (lchown).
- src/freebsd/users/database.cr:373-375 `remove_home` refuses the literal homes "/", "/nonexistent", "".
- src/freebsd/users/database.cr:70-74 `users` falls back to passwd(5) only on EACCES; the hash is never copied into the fallback, parse errors print only the name field (parser.cr:62).
- src/freebsd/users/login_class.cr:157-158 `getloginclass` into a fixed 256 byte buffer with the size passed; login_cap strings go through `String.new(ptr)` after a null check (login_class.cr:98-99).
- src/freebsd/cloud_init/crypt.cr:22,29 salts from `Random::Secure`, salt regex `\A...\z`, NUL in password rejected (crypt.cr:55), `crypt_r` (re-entrant) is used, a `*`-prefixed result is treated as failure.
- src/freebsd/rc/conf.cr:48,89 variable names must match `NAME_RE` (anchored `\A..\z`) before any read/write; `quote` (conf.cr:150-158) escapes `\ " $ backtick`; NUL in values rejected (conf.cr:61); `rc.conf` is parsed, never evaluated by a shell.
- src/freebsd/rc/conf.cr:306-310 service names reject `/`, NUL, leading `.`, whitespace, empty (blocks `../` in `rc.conf.d/<service>` and in the script lookup, service.cr:56).
- src/freebsd/rc/service.cr:47,113 action names must match `ACTION_RE`; the script is executed with an argv array (no shell), `clear_env: true` and a fixed `PATH` (service.cr:121-129); `chroot` is invoked by absolute path `/usr/sbin/chroot`.
- src/freebsd/atomic_file.cr:29 temp name carries `Random::Secure.hex(4)` plus pid; temp is in the same directory so `rename(2)` is atomic; `ensure` removes the temp on failure (atomic_file.cr:35-37); `File.chmod` after write defeats the umask (atomic_file.cr:32).
- src/freebsd/oci/runtime.cr:211 state saved with mode 0600 through AtomicFile; runtime.cr:196 lock file 0600; runtime.cr:259-268 mount point creation uses `follow_symlinks: false` and refuses symlink components.
- .github/workflows/*.yml: no `pull_request_target`, no secrets referenced, no `${{ github.event.* }}` interpolated into `run:` scripts, Pages deploy only on push to master/workflow_dispatch with job-minimal `permissions`.
- Sweep-wide: no use of backticks/`system`/`sh -c`/`popen` anywhere in src; every external program is run with an argv array and an absolute path (`/usr/sbin/bhyve`, `/usr/sbin/bhyveload`, `/usr/sbin/pkg`, `/usr/sbin/chroot`); no non-secure `Random`; no `Tempfile`/`mktemp`/`/tmp` literals in src; `Random::Secure` for all salts/keys (wireguard.cr:84,92, pf/dsl.cr:688,777, crypt.cr:29).
- src/freebsd/privdrop/env.cr:6-30 scrubs `LD_*` (partial list) and resets PATH; jail/process.cr:311 supports `clear_env`.
- CLOEXEC present on kqueue, inotify, pf, zfs, devfs, capsicum directory fds (kqueue/api.cr:13,96; inotify/api.cr:20; pf/device.cr:36; zfs/events.cr:74; devfs/ruleset.cr:281; capsicum/directory.cr:99,311,423); jail descriptor sets FD_CLOEXEC (jail/descriptor.cr:20).
- release/image.cr:67 default mirror is `https://download.freebsd.org`; Crystal's `HTTP::Client` verifies TLS by default (no `tls:` override anywhere in release/).

### Findings

#### CORE-1 `delete_user(remove_home: true)` can recursively delete outside the home (".." and non-canonical homes, name ".." valid)
- Severity: medium
- Status: fixed
- Where: src/freebsd/users/database.cr:373-376 (`remove_home`), 188-190 (call), records.cr:88-92 (`validate_name!`), database.cr:134-135 (default home `/home/<name>`), no home validation in `add_user`/`update_user` (database.cr:131-133, 168).
- Class: path traversal / destructive filesystem operation
- Attacker / precondition: whoever controls the `home` field that ends up in master.passwd (an `add_user`/`update_user` argument fed from untrusted data, or master.passwd of a jail/disk image under `root:` edited by the jail's root, e.g. `home` = `/../../..` or `//`), or a user name `..`; a privileged caller then runs `delete_user(..., remove_home: true)`.
- Impact: `FileUtils.rm_rf` of an arbitrary directory tree as root, e.g. the whole host filesystem.
- Evidence: the guard is an exact string compare against "/", "/nonexistent", "" only. `validate_name!` regex `\A[A-Za-z0-9._][A-Za-z0-9._-]*\$?\z` accepts "." and "..", so `add_user("..")` is accepted and its default home is `/home/..`; `File.join(@root, "/home/..")` is `/home/..`, which `Dir.exists?` is true for, so `FileUtils.rm_r` (stdlib file_utils.cr:415-425: recurse into every child when `Dir.exists? && !symlink?`) walks `/home/..` = `/`. The same holds for homes like `//`, `/.`, `/usr/..`, or with `root:` set `/../..` (`File.join("/jails/web","/../..")`). The stdlib does not resolve or confine the path. Verified by reading `rm_r`; not executed.
- Fix: in `Users.validate_name!` reject names consisting only of dots (and ".", ".."); add `validate_home!` for add/update (absolute, no `..`/empty/`.` components, no repeated slashes) and in `remove_home` compute `File.expand_path(File.join(root, home))`, require it to be strictly below `File.expand_path(root)` and not equal to `<root>`, `<root>/home`, `<root>/usr`, etc. (refuse depth < 2), refuse if any component is a symlink (`lstat` each, or open with `O_NOFOLLOW`/`O_RESOLVE_BENEATH` and `unlinkat`).
- Control: `Users.validate_name!` refuses names made only of dots (records.cr). New `Users.validate_home!` (records.cr) requires an absolute path without `..`, `.`, empty components or trailing slash; it runs in `add_user`/`update_user` and again in `remove_home` (the field may come from a hostile master.passwd). `remove_home` (database.cr `check_removable!`/`remove_home`) refuses `/`, `/nonexistent`, empty and any home shallower than two components, and deletes with `SafeFS.remove_tree(root, home)` (descriptor walk, no symlink following, does not cross file systems, `..` impossible). `delete_user(remove_home: true)` runs the check before changing master.passwd, so a bad home fails the call with no change.
- Test: spec/users/users_security_spec.cr "refuses user and group names made only of dots", "refuses homes that are not plain absolute paths", "does not delete anything outside the root for a hostile home in master.passwd", "removes a normal home tree"
- Residual risk / behaviour change: homes that are not plain absolute paths (relative, with `..`, `//`, trailing slash) are now rejected by add_user/update_user with InvalidError. A home on its own mount below the home directory makes remove_home raise (SystemError) instead of crossing the mount. delete_user raises InvalidError for existing users with such a home when remove_home: true (even though the account could previously be deleted).
#### CORE-2 `make_home` and `remove_home` follow symlinks inside an untrusted `root:` prefix (jail or mounted disk escape)
- Severity: medium
- Status: fixed
- Where: src/freebsd/users/database.cr:352-371 (`make_home`), 373-376 (`remove_home`); same pattern src/freebsd/rc/conf.cr:63,83,93,260,278-279 (`path_in`, `Dir.mkdir_p`, AtomicFile write) and src/freebsd/rc/service.cr:56,73,108-110, src/freebsd/cloud_init/rearm.cr:33-63.
- Class: filesystem symlink following / jail escape
- Attacker / precondition: root (or the writer) of the tree used as `root:` (a jail's directory, a mounted guest disk) can place symlinks at directory components such as `<root>/home`, `<root>/etc`, `<root>/etc/rc.conf.d`; a host-side privileged process then edits it.
- Impact: host files outside the root are created, chowned, deleted or overwritten with attacker-influenced content: `make_home` does `Dir.mkdir_p` + skel copy + `chown` of a path reached through a symlinked directory (`/jails/web/home -> /etc` yields chown of host files only for the last component because lchown is used, but `mkdir_p`, skel copy and the glob chown of `path/**/*` still operate inside the target); `RC::Conf.set(root: ...)` writes `etc/rc.conf` (rename, so creates the file in the host directory the symlink points to); `RC::Service` with `root:` and no jail executes `<root>/etc/rc.d/<svc>` (chroot, so by design in-root) but `host_path` lookups and `File.read(script)` run on the host side through symlinks; `Rearm` deletes `ssh_host_*`/`authorized_keys` through symlinked dirs.
- Evidence: every path is built by `File.join(@root, ...)` and used with path-based syscalls; no `realpath`/`O_NOFOLLOW`/`O_RESOLVE_BENEATH` check on intermediate components (only `oci/runtime.cr:259-268` implements component-wise lstat, so the pattern exists but is not reused). `File.chown(..., follow_symlinks: false)` only protects the final component.
- Fix: resolve the target with `File.realpath` on the parent and require it to start with `File.realpath(root) + "/"` before mkdir/copy/write/delete, or better, open `root` as a directory fd and use `openat`/`mkdirat`/`fchownat` with `O_RESOLVE_BENEATH` (the shard already has `Capsicum::Directory` with `LibOpenat::O_RESOLVE_BENEATH`, capsicum/directory.cr:311). Document that `root:` must not be writable by untrusted parties otherwise.
- Control: users `make_home`/`remove_home` use SafeFS descriptors below `root` (`SafeFS.walk`/`remove_tree`) with `Database#resolve` (default `Resolve::Beneath`: relative symlinks that stay inside the root, like `home -> usr/home`, work; absolute or escaping links fail with ENOTCAPABLE; `Database.new(root, SafeFS::Resolve::NoFollow)` refuses every symlink). The home is created with `mkdirat`, owner set through the descriptor and verified (`check_owner`), parent dirs are created root-owned. SafeFS errors are re-raised as `Users::SystemError`. rc: with `root:` != "/" Conf reads/writes go through `SafeFS.read_file(root, file)` and `AtomicFile.write_if_changed(root:, create_parents: true)` (NoFollow: a symlink anywhere below the root, also the file itself, raises `SafeFS::SymlinkError`); the rc.conf.d directory listing walks descriptors too (conf.cr `read_text`, `entry_kind`, `children`, `write`). Service looks up and reads scripts the same way (service.cr `script`, `enabled?`). Previous quirk fixed on the way: rc.conf.d entries were re-read with `root "/"` after the root had been prepended.
- Test: users_security_spec.cr "does not create a home through a symlinked parent directory", "unlinks a symlinked home instead of following it", "does not delete through a symlinked parent in strict mode", "follows a relative symlink that stays inside the root (usr/home)"; spec/rc/rc_security_spec.cr "does not write through a symlinked etc directory", "... symlinked rc.conf.d", "neither reads nor replaces a symlinked rc.conf", "does not read a symlinked rc.conf.d entry", "reads and writes normally below a plain root"
- Residual risk / behaviour change: Users, rc); cloud_init/rearm is CORE-8 (pkg agent. rc with `root:` now fails (SymlinkError) for guests that use symlinks inside the tree (e.g. a symlinked /etc/rc.conf, symlinked rc.conf.d). On the host (root "/") a symlinked last component of rc.conf is still resolved once (trusted). Race with a concurrent writer that has the same privilege is not covered. Raw SafeFS errors (not Users/RC errors) come out of rc Conf.
#### CORE-3 skel copy follows symlinks and copies file content; ownership applied after a non-atomic copy
- Severity: low
- Status: fixed
- Where: src/freebsd/users/database.cr:358-370
- Class: symlink following / info disclosure
- Attacker / precondition: `<root>/usr/share/skel` is under attacker influence (jail root, image) or contains a symlink (e.g. `dot.profile -> /etc/master.passwd`); `create_home: true` run as root.
- Impact: the target file's content is copied into the new user's home and then chowned to that user (readable secret leak, e.g. master.passwd hashes). Entries that already exist are skipped by `File.exists?(target)` (follows symlinks; a dangling symlink in home does not count as existing, but the home is brand new).
- Evidence: `FileUtils.cp_r` on a non-directory calls `File.copy`, which opens the source following symlinks; `Dir.each_child(skel)` entries are not lstat-checked. The directory is created 0755 under the caller's umask (`Dir.mkdir_p(path, 0o755)` is masked by umask; with umask 077 the home is 0700 and with a looser umask never wider than 0755, so no leak there).
- Fix: `File.info?(src, follow_symlinks: false)`; copy regular files and directories only, recreate symlinks with `File.symlink(File.readlink(src))` (or skip), open source with O_NOFOLLOW; chown each created entry immediately after creating it (fchown on the fd).
- Control: users/skel.cr `SkelCopy` copies `<root>/usr/share/skel` via descriptors: only regular files and directories (symlinks, devices, FIFOs skipped), sources opened `O_NOFOLLOW|O_NONBLOCK`, targets `O_EXCL|O_NOFOLLOW` created 0600 then `fchown` to the user before data is written and `fchmod` to the source mode with setuid/setgid/sticky stripped; existing entries are left alone; nesting limit 16; `dot.` to `.` only on top-level names as before. The old `**/*` chown pass is gone (each entry is owned at creation).
- Test: users_security_spec.cr "does not copy through symlinks and strips special mode bits"
- Residual risk / behaviour change: symlinks in the skeleton are no longer recreated (skipped).
#### CORE-4 `AtomicFile.write_if_changed`: symlink/hardlink/metadata handling, no O_EXCL, no fsync, TOCTOU
- Severity: medium
- Status: fixed
- Where: src/freebsd/atomic_file.cr:21-38 (callers: rc/conf.cr:279, fstab/table.cr:143, kenv/loader_conf.cr:47,122, unbound/config.cr:141, unbound/zone.cr:77, oci/runtime.cr:212)
- Class: filesystem (symlink, TOCTOU, temp file, durability, authorization)
- Attacker / precondition: local user with write access to the target's directory or to a symlink in it; or any crash/power loss at the wrong time; a root caller.
- Impact and evidence (each verified by reading the code):
  1. atomic_file.cr:21-22,29-34 `File.info?`/`File.read` follow a symlink at `path`, but `File.rename(tmp, path)` (line 34) replaces the symlink itself. A deliberately symlinked config (`/etc/rc.conf -> /usr/local/etc/rc.conf`, a ZFS/jail-managed file) is silently turned into a regular file, the link target is never updated, and the decision "unchanged" was made on the target's content. Not an escape, but a correctness/integrity bug and an attacker who can create the link controls what is read for the comparison.
  2. atomic_file.cr:31 `File.write(tmp, ...)` opens `O_WRONLY|O_CREAT|O_TRUNC` with no `O_EXCL|O_NOFOLLOW`. The only protection is a 32-bit random suffix plus the pid; the pid is guessable and 2^32 pre-planted symlinks are impractical but nothing enforces exclusivity. In a world-writable sticky directory (a documented use is `/tmp`-like staging via `root:`), a pre-created `tmp` (by hardlink to a victim file or symlink) would be truncated/written as root. `File.delete(tmp) if File.exists?(tmp)` (line 36) also follows the check-then-delete pattern.
  3. atomic_file.cr:32-33 `chmod`/`chown` are by path, after the write and before the rename: a window exists in which the tmp file has the creator's uid/gid and `perm & ~umask`. With `info` present the file is created with the process's egid (not the original group); if the original is 0640 root:operator the content is briefly readable by the caller's group, and `chown ... rescue nil` (line 33) silently ignores failure so a non-root caller ends up changing owner/group of a root-owned file with no error. By-path calls are also racy against a swapped tmp in a writable directory.
  4. No `fsync(tmp)` before rename and no `fsync` of the directory (lines 31-34): after a crash the new name can point to an empty/partial file (zero-length /etc/rc.conf, fstab, master-style files). Applies to all callers.
  5. The check at line 22 and the rename at line 34 are separate steps and the read-modify-write in callers (`RC::Conf.set`, conf.cr:63-79; `LoaderConf.update`) holds no lock: two concurrent writers lose updates, and a file replaced in between has its mode/owner (taken from the stale `info`, line 26,33) applied to the new content.
  6. `rename` breaks hardlinks, drops ACLs/xattrs/MAC labels and fails on `schg` files (EPERM, surfaces as an error); `info.file?` is only checked for the "unchanged" early return, so a non-regular `path` (FIFO, device, directory) is overwritten/renamed over without refusal.
  7. `File.read(path)` (line 22) reads the entire existing file with no size bound.
- Fix: open the temp with `LibC.open(tmp, O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC, perm)` (retry with a new suffix on EEXIST), `fchmod`/`fchown` on that fd before writing the data, `fsync(fd)`, `rename`, then `fsync` the directory fd; use `lstat`: if `path` is a symlink either resolve it with `File.realpath` and write the target's directory/file (documented), or refuse; refuse non-regular existing files; compare content by reading through the same fd/`openat` you will rename over, and take an advisory `flock` on a lock file (or on the directory) for read-modify-write callers; stop swallowing chown errors when the existing owner differs from the current uid (raise or return a distinct result).
- Control: `AtomicFile.write_if_changed` is rebuilt on `SafeFS` (src/freebsd/atomic_file.cr, src/freebsd/safe_fs.cr): a symlink or non-regular file at the target raises `SymlinkError` / `NotRegularError` (opt-in `follow_symlinks:` resolves a trusted host path once); with `root:` the path is walked with `openat(2)` without following symlinks or `..`; the temporary file is created `O_EXCL|O_NOFOLLOW` mode 0600, then `fchmod` / `fchown` through the descriptor (a failing `fchown` is an error), written, `fsync`ed, renamed, and the directory is `fsync`ed; hard links to the old file are not modified.
- Test: spec/safe_fs/safe_fs_spec.cr (symlink at target, symlinked parent, `..`, NUL, FIFO, hard link, modes, Beneath mode); spec/atomic_file/atomic_file_spec.cr
- Residual risk / behaviour change: Concurrent writers to the same file still race (last wins); callers must serialise. A symlink at the target now raises (it used to be replaced).
#### CORE-5 `RC::Conf.set` etc. accept arbitrary file paths and `..` (path traversal through `file:`/`root:`)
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
#### CORE-6 `RC::Service` reads and trusts script text from the (possibly untrusted) root to decide enablement; executes root-controlled scripts on the host when `root:` is used without jail
- Severity: low
- Status: partly-fixed
- Where: src/freebsd/rc/service.cr:72-78, 145-162, 120-129
- Class: process execution / privilege boundary
- Attacker / precondition: untrusted contents under `root:`.
- Impact: with `Service.new(name, root: untrusted_dir)` the script `<root>/etc/rc.d/<name>` is run via `chroot` as root; chroot is not a security boundary for a root process in the tree (documented as `chroot(8)` only; README says nothing about this). `literal`/`rcvar_of` parse with regexes on attacker text: `/^#{key}=.../m` with `key` fixed ("name", "rcvar"), so no ReDoS beyond linear; `Conf.rcvar(script_name)` re-validates via `check_service`, so a hostile `name=` value fails closed with `InvalidNameError`.
- Evidence: service.cr:127-128 (`chroot` then script) and 73 (`File.read` through symlinks, see CORE-2). `File.read` of the script has no size limit.
- Fix: document that `root:` execution is not a confinement; prefer `jail:`; bound reads.
- Control: reads of rc.conf files are bounded (`Conf::MAX_FILE` 4 MiB) and rc scripts read for `enabled?` are bounded (`Service::MAX_SCRIPT` 1 MiB) and never follow symlinks below `root:`. Docs (rc/README.md, Service class comment) now state that `root:` without `jail:` runs the script under chroot(8), which is not a confinement for a root process; untrusted trees must use `jail:`.
- Test: rc_security_spec.cr "refuses to read an rc.conf above the limit", "does not read a symlinked or oversized rc script to decide enablement"
- Residual risk / behaviour change: executing a script of an untrusted root on the host is accepted (documented), not prevented.
#### CORE-7 `release` downloader: unbounded body, https->http redirect downgrade, checksum from same channel, predictable `.part` file, `verify: false`
- Severity: medium
- Status: fixed
- Where: src/freebsd/release/http.cr:20-60 (redirects), 66-75 (`get_string` `gets_to_end`), 95-126 (`download`), release/image.cr:182-203, 205-230
- Class: network / checksum / DoS / filesystem
- Attacker / precondition: network attacker or malicious mirror (when a caller passes `http://` or a redirect points to one); local user able to write in the download directory.
- Impact: (a) a mirror or MITM can redirect `https://` to `http://` (the scheme check accepts both, http.cr:27) and then serve the image and the CHECKSUM file over plain HTTP, defeating verification, because the checksum is fetched from the same mirror and base URL (image.cr:163-165) rather than from a signed source (no GPG/`CHECKSUM.SHA256.asc`/signature check; the `checksum:` parameter exists but is optional). (b) `get_string`/`download` have no maximum size: a hostile server can exhaust memory (`gets_to_end`) or disk. (c) A 206 response is appended at the old offset without validating `Content-Range` start (http.cr:106-109); corruption is caught only when verification is on. (d) `path.part` is a predictable name opened with `File.open(part, "w"/"a")` (http.cr:110): follows a symlink planted by a local user in a shared directory (write as the caller, e.g. root) and uses mode 0666&~umask; `File.rename(part, path)` happens before any verification, so the final path contains unverified data until the caller verifies (image.cr:193-200 deletes it on mismatch, but a crash between leaves an unverified file at `path` that line 189 only reuses after re-verification, fine, but a later `extract` of a file the caller trusts is not re-verified). (e) `extract` to a device/path opens with `"w"` (image.cr:226) following symlinks, no O_NOFOLLOW; `verify: false` is one flag away.
- Evidence: http.cr:27 `uri.scheme.in?("http","https")`; no `max_bytes`; image.cr:182-203; checksum.cr only compares digests.
- Fix: refuse a redirect from https to http (and an initial `http://` unless `allow_insecure: true`); add `max_bytes:` (default a sane cap) to `get_string` and `download` (stop copying once exceeded, also compare `Content-Length`); validate `Content-Range: bytes <offset>-` on 206; open the `.part` with O_NOFOLLOW|O_CREAT (0600) and reject non-regular files; verify the digest of the `.part` before renaming into place; offer detached signature verification (`CHECKSUM.SHA256-FreeBSD-<ver>-<arch>.asc`/signify) and make `verify: false` loud in the docs.
- Control: see PKG-3 (https->http redirect refused, docs on unsigned checksum kept and sharpened), PKG-4 (exclusive 0600 `.part`, owner-verified resume, 206 Content-Range check, verify before rename, same-descriptor verify/extract, no-follow extract source/destination, 0700 directory) and PKG-5 (size caps, deadline). `verify: false` stays available and is documented as "exactly what the server sent".
- Test: spec/release/hardening_spec.cr (all examples listed under PKG-3/4/5); existing spec/release specs still pass (resume, 416, 200-restart, mismatch deletes, end-to-end extract).
- Residual risk / behaviour change: see PKG-3/PKG-4/PKG-5; additional public API: `Http.download_file`, `Image#download_file`, `max_bytes:`/`deadline:`/`checksum:` on download, `checksum:`/`follow_symlinks:` on extract/decompress.
#### CORE-8 cloud-init seed/rearm: predictable temp name, symlink-following writes/deletes, secrets in seed
- Severity: low
- Status: fixed
- Where: src/freebsd/cloud_init/seed.cr:70-77, src/freebsd/cloud_init/rearm.cr:33-73
- Class: filesystem
- Attacker / precondition: local writer in the output directory (seed); content of the image root (rearm).
- Impact: `write_file` uses `"#{path}.tmp#{Process.pid}"` with `File.open(temp,"w")` (no O_EXCL/O_NOFOLLOW, 0666&~umask): predictable name, symlink at that name is truncated/written as the caller; the seed contains user-data (password hashes, ssh keys, `chpasswd`) but is created world-readable under a default umask 022 (ISO files are also 0644, seed.cr:56). `rearm` (`File.exists? || File.symlink?` then `File.delete`, `File.write(root/firstboot)`) follows symlinked parent directories in an image root (see CORE-2) and deletes arbitrary host files if `etc/ssh` is a symlink to a host dir; `File.write(.../firstboot, "")` follows a symlink at `firstboot`.
- Evidence: the lines cited. No `mode:`/`perm:` on the temp.
- Fix: same as CORE-4 (use AtomicFile-style O_EXCL|O_NOFOLLOW|0600 open for the seed; document 0600), and for rearm lstat every component under `root` / use `openat` `O_RESOLVE_BENEATH` + `unlinkat`.
- Control: seed write via `SafeFS.write_file` (see PKG-2) and rearm via SafeFS walk/`remove_tree`/`write_file` (see PKG-1); no path is resolved by the kernel below the root, no predictable temp name, no follow-symlink open.
- Test: spec/cloud_init/hardening_spec.cr (rearm and seed groups).
- Residual risk / behaviour change: see PKG-1 and PKG-2.
#### CORE-9 Users: password hashes/plain passwords handled as ordinary Strings, and accepted unvalidated
- Severity: low
- Status: fixed
- Where: src/freebsd/users/database.cr:229-231 (`set_password`), 234-236 (`change_password`), records.cr:6-17 (`User` record), users/README.md; src/freebsd/cloud_init/crypt.cr:19,44-51
- Class: credential handling
- Attacker / precondition: log/inspect output, core dumps, callers passing malformed hashes.
- Impact: (a) `record User` auto-generates `inspect`/`to_s` that include the `password` hash, so `p user` or logging an exception holding a `User` leaks hashes (error messages elsewhere are careful, parser.cr:62). (b) `set_password`/`update_user(password:)` accept any string without checking it is a crypt hash or one of `*`, `*LOCKED*...`, so `""` (login without password, flagged by `passwordless?`) or a plaintext string is written silently; `lock_user` can stack the prefix. (c) the plaintext and the `Crypt::CryptData` stack buffer are never zeroized (crypt.cr:44-46); default SHA-512 rounds are crypt(3)'s 5000 (database.cr:235 passes `rounds: nil`). (d) `add_user(uid: 0)`/`gid: 0` is accepted (`id!` allows 0), creating a second uid-0 account with no warning.
- Evidence: cited lines.
- Fix: override `User#inspect` to redact `password`; validate `password` against `^(\*|\*LOCKED\*)?(\$\d\w?\$[^:\s]+)?$` unless `allow_empty: true`; pass a higher default `rounds` (>= 100_000) or document; wipe buffers (`data.to_unsafe.clear`/`Slice#fill(0)`) after use; require an explicit flag for uid/gid 0.
- Control: `User#inspect`/`to_s` redact the password (records.cr). `Users.validate_password!` accepts only `*`, `*LOCKED*` forms and crypt hashes `$id$...`; empty needs `allow_empty_password: true` / `set_password(allow_empty: true)`; applied in add_user, update_user, set_password. `change_password` default is 100000 SHA-512 rounds (`Database::DEFAULT_ROUNDS`, was crypt's 5000). `add_user`/`update_user` refuse uid 0 / gid 0 (that newly appear) unless `allow_zero_id: true` (checked after the in-use checks, so existing ExistsError behaviour is kept).
- Test: users_security_spec.cr "refuses a password that is not a hash...", "hashes with 100000 rounds by default", "does not show the hash in inspect or to_s", "refuses uid 0 or gid 0 unless asked"
- Residual risk / behaviour change: Zeroization accepted. the plaintext password and crypt's CryptData buffer are not wiped (a Crystal String cannot be; cloud_init/crypt.cr is outside my area). Callers passing legacy DES hashes (13 chars) or plain text now get InvalidError; `password: ""` now needs the flag; `add_user(uid: 0)` needs `allow_zero_id`.
#### CORE-10 Users: libutil fd and error handling details
- Severity: low
- Status: partly-fixed
- Where: src/freebsd/users/database.cr:386-393, 418-425, 452-456
- Class: resource leak / ordering (could not verify libutil internals: /usr/src is not present on this host)
- Attacker / precondition: callers triggering the validation errors (`InvalidError` from `scan_pw`/`scan_gr`).
- Impact: `pw_tmp(-1)` opens a temp file (line 387) and its fd is only consumed by `pw_copy`; if `scan_pw` raises (line 389-390) or the block raised after nothing, the tmp fd is not closed explicitly (`pw_fini` is expected to remove the temp name; the fd closing was not verified). Repeated failures in a long-running daemon could leak fds. The lock is on the master.passwd inode, which `pwd_mkdb` replaces by rename, so a waiter that opened the old inode can acquire a lock on the unlinked file (same limitation as vipw; the second process then edits a stale copy: `File.read(master_path)` under that lock reads the new path, but lock exclusion no longer holds). `add_user` composes several separately-locked steps (`add_group`, `edit_master`, `add_member`, `make_home`, database.cr:130-165) so a failure after `add_group` is repaired only for the private group, not for `add_member` failures (user left without some group memberships).
- Evidence: cited lines; libutil behavior is from memory, not verified.
- Fix: call `LibC.close(tmp)` in the `ensure` when `pw_copy` was not reached; lock a stable file (a dedicated lock path) or re-stat after `flock` to confirm the inode is still the current one; make `add_user` rollback complete.
- Control: in `edit_master`/`edit_group` the records are scanned (validated) before `pw_tmp`/`gr_tmp`, so the temp descriptor is opened only when pw_copy/gr_copy runs immediately after (no fd left when scanning raises). `lock_file` re-stats after `flock` and raises `LockedError` when master.passwd/group was replaced (inode/device changed) while waiting for the lock. `add_user` now rolls back on failure of add_member/make_home (user, memberships, private group, created home).
- Test: users_security_spec.cr "does not leave a temporary file behind when libutil rejects a record", "does not create a home through a symlinked parent directory" (asserts the account is rolled back). The post-flock inode check is not unit tested (needs a concurrent pwd_mkdb).
- Residual risk / behaviour change: libutil internals (whether pw_copy closes the temp fd on its error path) could not be verified, /usr/src is absent. Multi-file operations stay several separate edits (not a transaction). A partially created home is left if skeleton copying fails after the directory exists.
#### CORE-11 CI workflows: floating third-party action tags, no job permissions on the spec workflow, un-pinned toolchain
- Severity: low
- Status: fixed
- Where: .github/workflows/spec.yml:19-24,31-37,52; .github/workflows/pages.yml:21-35; shard.lock is git-ignored (.gitignore: `/shard.lock`, `git ls-files shard.lock` empty)
- Class: supply chain / CI hardening
- Attacker / precondition: compromise of an action repo or its mutable tag; of shards ameba/sqlite3 (development dependencies) or the FreeBSD package mirror.
- Impact: `vmactions/freebsd-vm@v1` (third party) runs repository code as root in a VM; it and `crystal-lang/install-crystal@v1`, `actions/*@v4/v5/v3` are pinned to movable tags, not commit SHAs. `spec.yml` has no top-level `permissions:` so the `GITHUB_TOKEN` gets the repo default (write on push events if the repo default is permissive); `pages.yml` has workflow-level `pages: write` and `id-token: write` (used only by the deploy job, acceptable, but granted to every job). `shards install` is run without `--frozen` and shard.lock is not committed, so dev dependencies (`~> 1.7.0` ameba, `~> 0.23.0` sqlite3) float; `pkg install` takes whatever the mirror serves. Positive: `pull_request` (not `_target`), no secrets, no expression injection, the Pages deploy runs only on push to master.
- Evidence: the cited lines.
- Fix: pin third-party actions to full commit SHAs (keep Dependabot for updates); add `permissions: contents: read` at the top of spec.yml; either commit shard.lock and use `shards install --frozen` or accept the float knowingly.
- Control: .github/workflows/spec.yml and pages.yml: all actions pinned to full commit SHAs resolved with `gh api repos/<r>/commits/<tag>` (checkout v4 11d5960a326750d5838078e36cf38b85af677262, install-crystal v1 47f17b5ecff0cc09e96fa95f5220311329bf4bc8, vmactions/freebsd-vm v1 ce0e1b31d546d0c27ad43c9ec18f10bca2487915, configure-pages v5 983d7736d9b0ae728b81ab479565c72886d7745b, upload-pages-artifact v3 56afc609e74202658d3ffba0e8f6dda462b719fa, deploy-pages v4 d6db90164ac5ed86f2b6aed7e0febac5b3c0c03e; the tag stays as a comment). spec.yml got `permissions: contents: read`; pages.yml has workflow-level `contents: read` and `pages: write` + `id-token: write` only on the deploy job.
- Test: none (CI config)
- Residual risk / behaviour change: shard.lock still not committed (`shards install` floats dev dependencies) and `pkg install` takes what the mirror serves: accepted, unchanged. The SHAs resolve the moving tags as of today (the `v4` etc. tag may be a newer patch release than the one used before). No Dependabot config added.
#### CORE-12 Examples that are copied as templates contain `/tmp` privileged-open and log-injection patterns
- Severity: low
- Status: fixed
- Where: examples/casper/static_server.cr:62 (`DOCROOT = "/tmp/static_site"`, opened by root, line 102-111), examples/casper/http_proxy.cr:73,80,126-131,222-253 (`/tmp/http_proxy.access.log`, `/tmp/http_proxy.visits.txt` created/opened as root, `File.open(VISITS_FILE, "w")` by the root helper), examples/privsep/kms.cr:20-22 (key in `/tmp/kms.key` created with `head > file && chmod 600`, race window between create and chmod).
- Class: filesystem (symlink/predictable names in /tmp), log injection
- Attacker / precondition: another local user on the machine running the example as root.
- Impact: a local user pre-creating `/tmp/http_proxy.visits.txt` or `.access.log` (symlink to `/etc/...`) makes the root helper append/truncate that file (`"a"` and `"w"` follow symlinks); `/tmp/static_site/index.html -> /etc/master.passwd` is opened by root and served on `GET /`; the `url` query value is logged and persisted unescaped (`%0A` decodes to a newline) so log/visit-file lines can be forged (`visits` parser then splits on tab/newline). The static server's own path filter is correct (`..`/absolute rejected, plus kernel `O_RESOLVE_BENEATH`).
- Evidence: cited lines.
- Fix: in the examples use a private directory (`/var/run/<app>`, mode 0700) or `O_NOFOLLOW|O_EXCL` and escape/`inspect` logged values; keep `umask 077` in the kms key recipe (`(umask 077; head -c 32 /dev/random > key)`).
- Control: examples/casper/http_proxy.cr keeps its state in `/var/run/http_proxy` (`ensure_private_dir`: created 0700, aborts unless root-owned, a real directory, not group/other writable) instead of /tmp, and writes request URLs to the log and visits file with control characters as `%XX` (`printable`). examples/casper/static_server.cr uses `/usr/local/www/static_site` and aborts unless the docroot is root-owned/not writable by others and index.html is a plain file. examples/privsep/kms.cr creates the key with `umask 077` as root in /var/run and `open_trusted_key` aborts unless it is a regular file owned by root with mode 0600, not a symlink.
- Test: examples compile (`crystal build --no-codegen`); no spec.
- Residual risk / behaviour change: the examples need the new paths and root-owned files as documented in their header comments.
#### CORE-13 `Privdrop::Env.scrub` list is incomplete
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
#### CORE-14 `Process.run` sites (pkg, chroot, bhyve): classification note
- Severity: info
- Status: not-applicable
- Where: src/freebsd/pkg/ensure.cr:40, rc/service.cr:126,128, bhyve/guest.cr:77,116, oci/runtime.cr:293, jail/process.cr:159
- Class: process execution
- Evidence: absolute paths, argv arrays, no shell. `bhyve/guest.cr:116` passes `spec.name`/`disk`/`host_root`/`-e` pairs to bhyveload as separate arguments; `disk` and `name` beginning with `-` would be taken as options by bhyveload (argument injection: `["-m", mem, "-d", disk, ..., name]` puts `name` last and options before, but a `name` such as `-h` after other options is still parsed because there is no `--` separator, bhyveload uses getopt). Whether names are validated is the bhyve reviewer's scope (`VM.valid_name?` exists, vm.cr:123); `pkg/ensure.cr:40` inherits the environment (`pkg bootstrap` runs with the caller's `PATH`/`LD_*`/proxy vars) and runs with stdout/err inherited.
- Fix: insert `--` / validate leading `-`; use `clear_env: true` with a fixed PATH for pkg bootstrap.
- Control: sites are outside my area (bhyve/pkg belong to other agents); rc/service.cr:126,128 verified: absolute path, argv array, `clear_env: true`, fixed PATH, no shell.
- Test: -
- Residual risk / behaviour change: Info; classification note. the bhyveload `--`/leading-dash and pkg bootstrap environment points stay with the bhyve and pkg agents.
#### CORE-15 HTTP client in `release/` does not cap redirects/headers per host and keeps no cookie jar (info), request headers copied
- Severity: info
- Status: not-applicable
- Where: src/freebsd/release/http.cr:35-48
- Class: network
- Notes: redirect limit exists (8). `HTTP::Client.new(uri)` gets default TLS verification; `Authorization` is never set by the library so no credential leak on cross-host redirects. Nothing to fix beyond CORE-7.
- Control: no code to change; redirect limit 8 and default TLS verification exist, Authorization is never set. Remaining release/http.cr hardening is CORE-7 (pkg agent).
- Test: -
- Residual risk / behaviour change: Info. -
### Cross-cutting sweep: call-site classification (src/, grep of Process.run/new/exec, backticks, system, sh -c, File.write/open/rename/delete/chmod/chown/tempname, Dir.mkdir, FileUtils, Tempfile, ENV[, Random)

Process execution (no backticks, `system`, `popen`, `sh -c`, `LibC.exec*` except `execve` in jail/process.cr):
- safe (absolute path, argv array, no shell): pkg/ensure.cr:40 (inherits env, see CORE-14), rc/service.cr:126,128, bhyve/guest.cr:77,116, oci/runtime.cr:293 (clear_env), jail/process.cr:159 (execve, PATH search at jail/process.cr:322-326 uses caller env's PATH or a default; fine).
- needs a control: bhyve/guest.cr:116 (leading `-` in name/disk, CORE-14).
- procstat/process.cr:259,519,533, jail/process.cr:228, sandbox/define.cr, privsep/service.cr hits are `Process.new` of internal Crystal types, not process spawns.

File writes / mutation (each location):
- atomic_file.cr:29-36 unsafe-ish: CORE-4. Callers rc/conf.cr:279, fstab/table.cr:143, kenv/loader_conf.cr:47,122, unbound/config.cr:141, unbound/zone.cr:77, oci/runtime.cr:212 inherit CORE-4; oci passes mode 0600, the others default to the existing file's mode or 0644 (unbound zone/config with secrets would be 0644 unless the caller passes `mode:`).
- release/http.cr:102,110,118,126 and release/image.cr:198,226: needs a control (CORE-7).
- cloud_init/seed.cr:73-76 and cloud_init/rearm.cr:63,73: needs a control (CORE-8).
- users/database.cr:358-375: needs a control (CORE-1/2/3).
- oci/runtime.cr:52,55,73,129,130,195-196,260-262: safe as written for the mount points (lstat, refuses symlinks, 0700 dirs, 0600 lock; `Dir.mkdir_p(@root, 0o700)` takes an existing wider-mode root as is); state dir creation `Dir.mkdir(state_dir, 0o700)` is exclusive (EEXIST); `rm_rf(state_dir(id))` is confined by `ID_PATTERN` (validate_id!). Not fully reviewed (OCI is another reviewer's area).
- zfs/template.cr:62 `File.open(volume.device, "r+")` writes to a zvol cdev path derived from dataset names: safe given dataset validation (not reviewed).
- audit/pipe.cr:131, audit/trail/reader.cr:134,162, audit/event_database.cr:110, devd/connection.cr:30, devfs/conf.cr:55, rctl/conf.cr:36, net/wireguard.cr:372, oci/config.cr:272, fstab/api.cr:5, kenv/loader_conf.cr:35: read-only opens of caller-supplied paths; safe (read), unbounded reads (`File.read`) of config files: low DoS only with untrusted paths.
- jail/process.cr:339 `/dev/null` open: safe.
- No `File.chmod`/`chown`/`File.tempname`/`Tempfile` outside atomic_file.cr and users/database.cr.

Environment: ENV[ in privdrop/env.cr (scrub), jail/process.cr:311,324, rc/service.cr:122 (`TERM` only), none leaks secrets.

Random: no non-secure `Random` (pf/rule.cr:88 is a `PoolType::Random` enum value, not an RNG). Keys/salts: `Random::Secure` throughout.

### Not reviewed / limits
- Did not execute any code (read-only); CORE-1 `rm_r` behavior verified from the Crystal stdlib source, not by running it. libutil behavior (pw_tmp fd lifetime, pw_fini cleanup, lock/rename inode issue) is from memory: /usr/src is not on this host.
- Not reviewed in depth (other areas): jail/process.cr fork/exec fd closing, oci/, bhyve/, release/archive parsing, cloud_init YAML generation, unbound/fstab/loader_conf generated-config injection, casper/privsep/sandbox code, pf/net/netlink parsing.
- The Makefile was read: `version` rewrites `src/**` with sed via `$f.tmp` and `mv` in the working tree (dev-time only, trusted input); `tag`/`spec` targets are benign; no findings.
- shard.yml: dev dependencies only (ameba, sqlite3), no runtime shard dependencies; nothing to report.
- Examples other than those listed were skimmed for `Process`/`File`/`ENV`/`/tmp`/secret handling only.


## Sandboxing primitives: casper, capsicum, privsep, sandbox, privdrop, nvlist

Scope: every .cr file under src/freebsd/{casper,capsicum,privsep,sandbox,privdrop,nvlist}/ and the six entry files, plus README claims. Read-only review. The only experiment was a C program (in the scratchpad) that unpacks and destroys deeply nested libnv lists.

### Controls already in place
- src/freebsd/privdrop/drop.cr:143-153 `drop` runs the fixed order groups (initgroups, or setgroups(0)) -> chroot -> setgid -> setuid -> env scrub. setuid is last and every step raises on failure.
- src/freebsd/privdrop/drop.cr:17 `chdir("/")` directly after `chroot`.
- src/freebsd/privdrop/env.cr:6-30 `Env.scrub` removes the LD_*/IFS/ENV/BASH_ENV variables and forces PATH=/usr/bin:/bin.
- src/freebsd/capsicum/capability.cr:15-17 `cap_enter` result is checked and raised (fail closed). capability.cr:195-203 `cap_rights_limit` result is checked and raised. capability.cr:243-263 ioctl/fcntl limits exist (an empty list forbids all ioctls).
- src/freebsd/capsicum/directory.cr:99 directory fd opened `O_DIRECTORY|O_CLOEXEC`. directory.cr:105-113 rights are applied immediately and the fd is closed if applying fails.
- src/freebsd/capsicum/directory.cr:125 and 423 default rights union and `O_RESOLVE_BENEATH` on every `openat`. directory.cr:201, 232, 249 `AT_RESOLVE_BENEATH` on fstatat/faccessat/unlinkat. directory.cr:311 `opendir_at` uses `O_RESOLVE_BENEATH|O_CLOEXEC`.
- src/freebsd/capsicum/directory.cr:469-494 `directory_for` accepts only absolute paths, normalises them lexically and rejects sibling-prefix matches (`/variant` vs `/var`). Anything that does not match falls through to libc, which returns ECAPMODE inside the sandbox.
- src/freebsd/capsicum/integrate/sqlite.cr:227, 239, 248-252, 262, 277-278 SQLite open/access/stat/lstat/unlink/openDirectory are forced beneath the registered directory fd.
- src/freebsd/capsicum/process_descriptor.cr:221 and 230 pdfork child ends with `_exit` (no atexit handlers). The `wait` loop handles EINTR with the remaining timeout (113-114).
- src/freebsd/sandbox/define.cr:13-15 and 554-561 the `bind` listener fd gets `DEFAULT_LISTENER_RIGHTS` unless the caller opts out. define.cr:539 `directory` defaults to `[:lookup,:read,:fstat]`.
- src/freebsd/sandbox/define.cr:577-592 order is jail enter -> harden -> privdrop -> `cap_enter` -> edges. `harden` is on by default in every child (define.cr:493, `harden = is_child`).
- src/freebsd/sandbox/define.cr:711-725 the privileged listener is bound from a literal IP (no DNS).
- src/freebsd/privsep/supervisor.cr:71 all pair sockets are created `SOCK_SEQPACKET|SOCK_CLOEXEC`. supervisor.cr:84-96 each child closes inherited process descriptors, drops every socket end that is not its own (`keep_only`) and detaches from the Casper helper registry (casper/helper.cr:152-158).
- src/freebsd/privsep/supervisor.cr:185-202 `fail!` pdkills every child and `_exit`s. Child process descriptors are non-daemon, so the kernel kills the children when main dies.
- src/freebsd/privsep/wire.cr:140 `MSG_CMSG_CLOEXEC` on received fds. wire.cr:98-99 control buffer sized for `max_fds`. wire.cr:158 `MSG_CTRUNC` is a trap. wire.cr:159, 163, 169, 172-180 continuation fds, EOF mid-record, oversize record, short header, wrong version, unknown kind, length field and nfds mismatches all raise `ProtocolError` and close the received fds. wire.cr:108-109 send-side limits. wire.cr:219 `MSG_NOSIGNAL`.
- src/freebsd/privsep/guard.cr:113-143 callee-side rate, in-flight and error-budget enforcement. guard.cr:51-54 limit validation.
- src/freebsd/privsep/edge.cr:281 first frame must be HELLO. edge.cr:295-302 HELLO checks peer name, wire version and API id. edge.cr:309 CALL to a non-serving side is a violation. edge.cr:349 reply to an unknown id is a violation. edge.cr:357, 373-374 EVENT/CONTROL/fds-on-control checks.
- src/freebsd/privsep/service.cr:225 undeclared handler exceptions cross the wire as "internal error" unless `expose_errors`. service.cr:111-117 `Secret` in an rpc signature is a compile error without `allow_secret`. service.cr:259, 262-271, 305-307, 359-361 fd counts in requests, replies and events are validated. service.cr:372-381 a returned fd is `dup`ed (CLOEXEC) and rights-limited before it is sent.
- src/freebsd/privsep/codec.cr:41-47 and nvlist/pull_parser.cr:247-253 decode converts every nvlist problem into `ProtocolError`. Types are checked before any libnv `get_*` call, which would `abort()` on a mismatch. nvlist/serialization.cr:70 narrow integers are converted with checked `T.new(UInt64)`.
- src/freebsd/privsep/runtime.cr:72-76 default trap action is `_exit(70)`. runtime.cr:83-91 `dup_fd` uses `F_DUPFD_CLOEXEC`.
- src/freebsd/privsep/harden.cr:22-31 `PROC_TRACE_CTL_DISABLE` plus `RLIMIT_CORE=0`, both raising on failure.
- src/freebsd/privsep/secret.cr:43-49 and 94-96 mmap'd region outside the GC heap, mlock, MADV_NOCORE, INHERIT_NONE, `explicit_bzero` on close. secret.cr:60 `Secret.new(bytes)` wipes its source. secret.cr:108-114 `inspect`/`to_s` print `[SECRET]`.
- src/freebsd/casper/pwd.cr:114-123 the Crystal `Passwd` record drops `pw_passwd`. casper/syslog.cr:103 the message is always passed as an argument to a constant "%s" format (no format-string injection).
- src/freebsd/casper/net.cr:372-384 the net limit is applied before the Casper channel is closed. The `register_*` macros close the system channel before the sandbox starts, so the sandbox cannot open further services from it.
- src/freebsd/casper/audit_helper.cr:395-396 token `kind` allow-list in the helper. The helper decodes with the type-checked `PullParser`.

### Findings

#### SBX-1 Audit helper writes caller-supplied identity and event type verbatim
- Severity: medium
- Status: partly-fixed
- Where: src/freebsd/casper/audit_helper.cr:135-140 (`Token.subject`), 242-264 (client builds uid/egid/ruid/rgid/pid/session/terminal), 163-185 (event is a client UInt16), 397-444 (helper maps tokens to `au_to_subject32` with `auid = AU_NOAUDITID`), 449-450 (`au_close(d, keep, req.event)`)
- Class: authorization / privilege and sandboxing
- Attacker / precondition: a compromised sandboxed process, or any other holder of the `Helper::Client` socket. The audit helper is the one component meant to protect the audit trail from the sandboxed process.
- Impact: the sandboxed side can write records of any BSM event type (e.g. authentication events) with any uid, pid, session and terminal address, and any text. It can therefore forge or mask security-relevant audit entries. The file comment (audit_helper.cr:54-55 "captured from the sandboxed caller so the helper writes the caller's credentials") shows the trust model is deliberate. The README does not say the trail can be forged by a compromised client.
- Evidence: the helper handler reads `tok.uid/egid/ruid/rgid/pid/session` with `not_nil!` from the request and passes them straight to libbsm. It never consults the socket peer. `req.event` is not checked against an allow-list.
- Fix: in the helper take uid/gid/pid from the peer (`getpeereid`/`LOCAL_PEERCRED` on the helper socket) and ignore the client's subject fields. Optionally restrict `event` to an allow-list given at registration (`register_audit_helper(events: [...])`). Prefix client `text` with a helper-written marker so forged and genuine records can be told apart.
- Control: `AuditHelper.write_record` (casper/audit_helper.cr) ignores the uid/egid/ruid/rgid/pid/session a client puts in a `subject` token and takes them from the kernel's record of the client process (`Procstat.process?` of the helper's parent pid, captured when the helper starts). Event numbers are checked against an allow-list before libbsm is touched: by default only the third-party user range 32768..65535 (so kernel/system events such as login cannot be forged), or exactly the list given as `register_audit_helper(events: [...])`. Tokens are shape-checked (`validate`: kind, required fields, address/terminal parse, status/retval range, text <= 4096 bytes, <= 64 tokens).
- Test: spec/casper/sbx_hardening_spec.cr "allows only the user-space event range by default", "restricts to the allow-list when one is given", "validates tokens before libbsm is touched", and the fixture-driven "keeps sibling helpers apart, refuses forbidden events and oversize requests" (event-kernel / event-unlisted refused, event-listed accepted end to end through the real helper).
- Residual risk / behaviour change: the `text`, `address` and `terminal` contents are still the sandboxed client's claims (no helper-written marker prefix was added); a compromised client can still write any text under an allowed event number, as its own pid/uid. Default events outside 32768..65535 are now refused (all AUE values in this library are >= 32768). The subject is the client process's current identity, not that at socketpair time. `session` is the kernel sid.
#### SBX-2 Audit helper leaks the `au_open` record descriptor on any handler exception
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
#### SBX-3 Helper server allocates attacker-chosen sizes (up to 4 GiB per field)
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
#### SBX-4 Registered helpers inherit the client sockets and process descriptors of later-forked sibling helpers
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
#### SBX-5 A malformed supervisor CONTROL frame kills the supervisor reader instead of trapping (fail open)
- Severity: medium
- Status: fixed
- Where: src/freebsd/privsep/supervisor.cr:146 (`TrapKind.from_value?(report.kind.to_i)`), src/freebsd/privsep/edge.cr:266-277 (`reader_loop` rescues only BudgetError, ProtocolError, IO::Error) and 375 (control handler is called inline from the reader)
- Class: privilege and sandboxing (supervision) / parsing untrusted input
- Attacker / precondition: a compromised child sends a CONTROL frame whose `kind` field is greater than Int32::MAX. `Codec.decode` accepts it (it is a UInt32), then `UInt32#to_i` raises `OverflowError` outside the decode `rescue`.
- Impact: the exception escapes `reader_loop`, the reader fiber for that edge dies, and nothing traps or closes the edge. Main stops reading from that child's supervision channel, so later EOF/trap reports from it are never seen. The privsep README (privsep/README.md:179-181) promises that "no payload can crash the receiver - at worst it trips a trap". Here the supervisor silently loses a child. This is not an exploit of the data plane, but it defeats the fail-closed design for the very process the supervisor should distrust most.
- Evidence: `handle_control` (edge.cr:372-376) calls the user-supplied handler without any rescue. `supervise_main`'s handler raises `ProtocolError` only for the unknown op.
- Fix: in `reader_loop` add `rescue ex : Exception` that traps `TrapKind::Violation` (and closes the edge). In supervisor.cr use `report.kind.to_i64` or `TrapKind.from_value?` after a range check.
- Control: `Edge#reader_loop` (privsep/edge.cr) has a final `rescue ex : Exception` that traps `TrapKind::Violation` ("reader failed: <class>") and closes the edge, so no exception in a frame/control handler silently ends the reader. The supervisor converts the report kind with `to_i64` (supervisor.cr), so a kind above Int32::MAX falls back to Violation instead of overflowing. Also: reply fibers now treat a send `IO::Error` (socket closed under them) as a shutdown instead of an unhandled fiber exception.
- Test: spec/privsep/sbx_hardening_spec.cr "traps (instead of silently losing the reader) when a control handler raises".
- Residual risk / behaviour change: a bug in a user event/control handler that raises a non-ProtocolError now traps (exit 70 under supervision) where it used to kill only that reader.
#### SBX-6 A peer that sends calls but never reads replies makes the server accumulate blocked fibers and buffers without bound
- Severity: medium
- Status: fixed
- Where: src/freebsd/privsep/edge.cr:316-331 (`finish_call` runs before `@wire.send`, intentionally, per the comment at 317-320), src/freebsd/privsep/wire.cr:99 (`write_timeout = nil`), 121 and 196-234 (send waits for writability forever while holding `@wmutex`)
- Class: resource exhaustion
- Attacker / precondition: the (less trusted) client of a privsep edge (e.g. a compromised frontend talking to a privileged `kms` process), with default limits (`rate` off).
- Impact: the client stops reading its socket while still sending requests. The first reply blocks in `sendmsg` holding the write mutex. Each further call is admitted (in-flight slot already released), dispatched, and its reply fiber then parks on the mutex holding its reply payload (up to `max_frame`, 1 MiB). Memory and fiber count in the privileged server grow until it is OOM-killed. The error budget does not apply (replies are not errors), and the call `timeout` only bounds the caller side.
- Evidence: reasoned from the code above; not executed.
- Fix: count a call as in-flight until its reply is fully sent (move `finish_call` after the send) or cap queued replies per edge and trap `Budget` beyond it. Add a write deadline (poll with timeout) so a peer that does not drain for N seconds is trapped.
- Control: `Edge` counts replies that were dispatched but not yet written (`@unsent`, edge.cr). An honest caller holds a slot until it has read the reply, so at most `max_in_flight` can be unsent; above `2 * max_in_flight` the edge raises `BudgetError` ("peer does not read replies") which traps `TrapKind::Budget` and closes the socket, unblocking the parked senders. The existing in-flight release before send (needed to avoid tripping honest callers) is kept.
- Test: "traps a peer that sends calls but never reads the replies" (raw peer, paced calls with 512 KiB replies; asserts the Budget trap reason).
- Residual risk / behaviour change: no write deadline was added; one reply can stay blocked in `sendmsg` until the trap fires, bounded by the count above (at most 3 x max_in_flight fibers and replies held). The finding's "never trapped" case is closed.
#### SBX-7 Casper services are installed unrestricted unless the caller narrows them (fail-open defaults)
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
#### SBX-8 No inherited-fd sweep before `cap_enter`; `open` directive hands out full-rights fds by default
- Severity: low
- Status: partly-fixed
- Where: src/freebsd/capsicum/capability.cr:14-21 (`sandbox!`), src/freebsd/sandbox/define.cr:524-533 (the `open` directive applies rights only if `rights:` is given), define.cr:577-592 (no `closefrom`, no fd enumeration before `Capsicum.sandbox!`); src/freebsd/privsep/supervisor.cr:89 (children keep stdin/stdout/stderr and anything else open before the fork)
- Class: privilege and sandboxing (fd leak)
- Attacker / precondition: the process is started with extra open descriptors (daemon wrapper, inherited logfile/socket) or the program opens something before `Sandbox.define`; code execution in the sandboxed body.
- Impact: `cap_enter` does not restrict descriptors that already exist. Every fd the process still holds keeps all its Capsicum rights inside the sandbox. A grep over the six areas finds no `closefrom`/`close_range`; the library cannot guarantee "only the declared resources are reachable". Separately, a handle returned by `open("db", File) { ... }` has all rights (fchmod, fchown, ftruncate, mmap with exec) unless the caller passes `rights:`.
- Evidence: `rg "closefrom|close_range"` over the areas returns nothing; the `open` directive code path at define.cr:524-533 has no default.
- Fix: before `sandbox!` enumerate descriptors (`fcntl(F_CLOSEM)`/`closefrom(3)` above the declared set, or `procstat`-style `kinfo_file` walk) and either close or rights-limit them. Give `open` a default minimal right set for `IO::FileDescriptor` handles.
- Control: the `open` directive (sandbox/define.cr, `Sandbox.__apply_default_file_rights`) now limits an `IO::FileDescriptor` handle with no `rights:` to what its open mode needs (seek, fstat, fcntl, event, flock, mmap, plus read and/or write+fsync by `F_GETFL`); never fchmod/fchown/ftruncate/futimes/mmap_x. `rights: false` keeps an unrestricted fd.
- Test: spec/sandbox/sbx_hardening_spec.cr "limits an opened file to what its open mode needs, unless rights: false" (ro / r+ / raw handles in a built fixture).
- Residual risk / behaviour change: no inherited-descriptor sweep before `cap_enter` was added. A safe one needs a snapshot of the descriptors that existed at process start (the runtime's own kqueue/pipes are created later and fd numbers get reused), which cannot be done reliably inside `define`; launchers should close stray descriptors (`daemon(8)`, `closefrom`). Code that did `chmod`/`truncate`/`chown` on an `open` File handle inside the sandbox now fails unless it passes `rights:` (list including `:fchmod`, `:ftruncate`, ...) or `rights: false`. `:ioctl` is not in the default (the rights enum has no ioctl member), so `tty?` on such a handle is false.
#### SBX-9 `fileargs` opens declared files with unlimited rights and follows symlinks
- Severity: low
- Status: partly-fixed
- Where: src/freebsd/casper/fileargs.cr:86-87 and 103-104 (`rightsp` is a null pointer, the comment at 14 says "pass nil for all rights"), 80-83 (`flags` default 0, no `O_NOFOLLOW`/`O_NONBLOCK`)
- Class: privilege and sandboxing / filesystem (symlink)
- Attacker / precondition: a compromised sandboxed body; for the symlink part, a local user who can replace a declared path in a directory they control.
- Impact: every fd obtained from `fileargs_open` carries all rights (fchmod/fchown/mmap with exec on a read-only fd), although only read and fstat are typically needed. If a declared path lives in a world-writable directory (e.g. `/var/tmp/app.conf`), the root helper's `open(2)` follows a planted symlink and hands the sandbox a descriptor for the target. This was not tested; the exact-match enforcement is inside libcap_fileargs, which I did not review.
- Evidence: `build_argv`/`create` expose no rights parameter.
- Fix: add a `rights:` parameter and pass a `cap_rights_t` limited to read/seek/fstat by default; document `O_NOFOLLOW` in `flags` for paths under writable directories.
- Control: `FileArgs.create`/`install_fileargs!`/`register_fileargs` (casper/fileargs.cr) pass a `cap_rights_t` to libcap_fileargs. Default: read, seek, fstat, fcntl, event, mmap (+write when `flags` open for writing). `rights:` chooses a set; `unlimited_rights: true` restores all rights. Doc says to add `LibC::O_NOFOLLOW` to `flags` for paths in writable directories.
- Test: "limits the descriptors it hands out to read-only rights by default" (includes fchmod(2) failing), "can be asked for explicit rights or for none (old behaviour)".
- Residual risk / behaviour change: symlinks in declared paths are still followed by default (defaulting to O_NOFOLLOW would break `/etc/localtime`-style declared symlinks); opt-in only. Callers that wrote through a fileargs fd must keep `flags` writable (write is then granted) but lose fchmod/ftruncate/flock-style extras unless they pass `rights:`.
#### SBX-10 Path strings reach `*at` syscalls without NUL check; no `O_NOFOLLOW`/`O_EXCL` for sandbox writes
- Severity: low
- Status: fixed
- Where: src/freebsd/capsicum/directory.cr:159 (`openat`), 205 (`fstatat`), 232 (`faccessat`), 249 (`unlinkat`), 309 (`openat` in `opendir_at`); capsicum/integrate/file.cr:35-46; capsicum/integrate/sqlite.cr:227; casper/fileargs.cr:122, 156, 171; directory.cr:388-398 (`open_flag` offers only `O_CREAT|O_TRUNC` and `O_CREAT|O_APPEND`)
- Class: filesystem (symlink/hardlink) / memory safety (unterminated or truncated C strings)
- Attacker / precondition: a sandboxed program that checks a path (suffix, allow-list) and then calls `Directory#open`/`File.open`; or code that writes into a directory that other users can write to.
- Impact: Crystal's own `File.open` calls `check_no_null_byte` (stdlib unix/file.cr:19). The overridden `Crystal::System::File.open/info?/exists?/delete` hooks and the `Directory` methods pass the String straight to C, so `"evil\0.png"` is truncated to `evil` after the caller's suffix check. `O_RESOLVE_BENEATH` keeps the result beneath the directory fd but does not stop symlinks or hardlinks inside it; sandbox writes cannot ask for `O_NOFOLLOW` or `O_EXCL` (no `x` mode), so a "w" open truncates whatever an in-directory link points to.
- Evidence: no `check_no_null_byte`/`includes?('\0')` in the six areas.
- Fix: reject paths containing NUL at the top of `open_fd`/`info?`/`accessible?`/`delete`/`opendir_at` and in the hooks (raise `ArgumentError`). Add `exclusive:`/`nofollow:` options (map to `O_EXCL`/`O_NOFOLLOW`) to `open_fd`.
- Control: new `FreeBSD::Capsicum.check_path!` (capsicum/errors.cr) raises `ArgumentError` on a NUL byte. Called in `Directory.open`, `open_fd`/`open`/`open_io`, `info?`, `accessible?`/`exists?`, `delete`, `opendir_at`, in `Capsicum.directory_for` (so the File.open/info?/exists?/delete hooks refuse it), and in `FileArgs#open_fd`/`lstat`/`realpath`. `Directory#open_fd`/`open`/`open_io` gain `nofollow:` (`O_NOFOLLOW`) and `exclusive:` (`O_EXCL`, creating modes only).
- Test: spec/capsicum/sbx_hardening_spec.cr "rejects a relative path with a NUL byte in every method", "rejects a NUL in a path routed through File.open / File.info? hooks", "nofollow: true refuses to write through a planted symlink" (also shows the default still follows the link), "exclusive: true refuses to open an existing name and creates a new one", "keeps ordinary reads and writes working"; spec/casper "rejects a path with a NUL byte" (fileargs).
- Residual risk / behaviour change: `nofollow`/`exclusive` are opt-in (default behaviour unchanged); hard links planted by another user are not detected. SQLite integration paths are C strings and cannot carry a NUL, so no change was needed there. A NUL path that used to be silently truncated now raises.
#### SBX-11 `Privsep::Secret` hygiene has gaps that contradict its stated guarantees
- Severity: low
- Status: partly-fixed
- Where: src/freebsd/privsep/secret.cr:47-49 (`mlock`, `madvise`, `minherit` results ignored, only `@locked` is kept), 66-70 (`Secret.read`), 126-128 (`Secret.new(pull)`); src/freebsd/privsep/wire.cr:88 (`@rbuf` never wiped), 182 (`@rbuf[...].dup`); privsep/codec.cr:27 (pack buffer freed without wipe)
- Class: network/crypto (key handling and zeroization)
- Attacker / precondition: memory disclosure (core dump, swap, a bug elsewhere) in a process holding a `Secret`; a fork of the process.
- Impact: (a) if `minherit(INHERIT_NONE)` fails, a later fork maps the secret into the child, and the code does not notice. Failing `mlock` is surfaced only by `locked?`. (b) The comment at 64-65 says `read` goes "straight into secret memory (no intermediate heap copy)". For reads under half the IO buffer size (`IO::Buffered#read`, buffered.cr in the Crystal stdlib) the bytes pass through the `File`'s GC-heap read buffer, which is never wiped. A 32-byte key read from a `File` always takes that path. (c) A secret sent through an `allow_secret` rpc leaves copies in the nvlist pack buffer, the frame buffer and the decoded `Bytes`; only the final `Secret` copy is wiped.
- Evidence: code as cited; the buffered-read behaviour was checked in the installed Crystal stdlib.
- Fix: check `minherit`/`madvise` results and raise (or expose `protected?`); read with `IO::FileDescriptor#unbuffered_read` or `read_buffering = false`; wipe `@rbuf`, the pack buffer and decoded `Bytes` for `allow_secret` rpcs; update the doc comment.
- Control: `Secret.new(size, require_lock: false)` (privsep/secret.cr) now checks `madvise(MADV_NOCORE)` and `minherit(INHERIT_NONE)` and, on failure, unmaps and raises (and raises on a failed `mlock` only with `require_lock: true`). `Secret.read` switches a buffered IO's `read_buffering` off for the read (restored after) so short reads do not pass through the File's heap buffer. For `allow_secret` rpcs the wire receive buffer is wiped after every frame, the send frame buffer after every send, and the nvlist pack buffer before it is freed (privsep/wire.cr, codec.cr).
- Test: spec/privsep/sbx_hardening_spec.cr "reads a Secret from a File without using the file's heap buffer" (content correct, buffering restored). The failure paths of madvise/minherit were not forced.
- Residual risk / behaviour change: heap copies remain: the `Frame` payload `.dup` and decoded `Bytes` on the receive side, the `Codec.encode` result `Bytes`, and anything the File had already buffered before `Secret.read` (pass a fresh IO). `mlock` stays best effort by default (`locked?`).
#### SBX-12 `Privdrop.drop` is not self-checking; `Env.scrub` is an incomplete denylist applied after setuid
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
#### SBX-13 Strings chosen by a child flow unsanitised into main's stderr and the audit record
- Severity: low
- Status: fixed
- Where: src/freebsd/privsep/supervisor.cr:145-147 (`TrapReport` fields `process`, `peer`, `reason` decoded as is and used as the `TrapEvent`), 192 (`STDERR.puts "... #{event.process} reports #{what}..."`), src/freebsd/sandbox/define.cr:628 (`__r.text "privsep ... process=#{__event.process} peer=#{__event.peer}: #{__event.reason}"`)
- Class: parsing untrusted input (log injection) / authorization (attribution)
- Attacker / precondition: a compromised child (it has a control channel to main).
- Impact: a child can inject newlines or control characters into main's log, name another process in `process=` to misattribute the incident in the audit trail, or send up to 1 MiB of text per report. The report is only emitted once (main then exits), so the damage is to the forensic record.
- Evidence: no validation that `report.process` equals the edge's `peer` name, no escaping or length cap.
- Fix: ignore `report.process` and use the edge peer name; escape control characters (`inspect`) and truncate `reason` and `peer` to a short length before logging or auditing.
- Control: `Graph.supervise_main` (privsep/supervisor.cr) builds the `TrapEvent` from the edge the report arrived on (`edge.peer`), ignoring the `process` name the child claims, and passes `peer` and `reason` through `Graph.sanitize` (control characters replaced by `?`, invalid UTF-8 scrubbed, truncated to 64 / 256 characters with `...`) before they reach stderr and the audit text.
- Test: spec/privsep/sbx_hardening_spec.cr "sanitises a child's trap report before it reaches the log".
- Residual risk / behaviour change: the child can still choose the (sanitised, truncated) `peer` text; reports from a child are now attributed to that child's own name.
#### SBX-14 Several descriptors are created without close-on-exec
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
#### SBX-15 Descriptors received from a peer are closed only by finalizers (unconfirmed accumulation)
- Severity: low
- Status: fixed
- Where: src/freebsd/privsep/service.cr:371 and 317 (`IO::FileDescriptor.new(handle: fds[i])` for request/event fds, closed only if GC finalizes the wrapper), service.cr:373-383 (the handler's returned `__result` is `dup`ed to `__out` but the original is never closed)
- Class: resource exhaustion
- Attacker / precondition: a client that repeatedly calls an rpc taking an `IO::FileDescriptor` argument (or an rpc returning an fd) with default limits (`rate` off).
- Impact: the fd stays open in the privileged server until the garbage collector runs. Whether GC runs often enough to keep up depends on allocation rate; if not, the process reaches RLIMIT_NOFILE and `accept`/`open` fail. I did not demonstrate it.
- Evidence: reading the generated dispatch code; no explicit `close`.
- Fix: close request fds explicitly in an `ensure` after the handler returns, and close `__result` after the `dup`.
- Control: generated rpc dispatch (privsep/service.cr) keeps the `IO::FileDescriptor` it builds for each fd argument and closes it in an `ensure` after the handler returns (also for event callbacks); an fd the handler returns is closed right after it was `dup`ed for the peer.
- Test: spec/privsep/sbx_hardening_spec.cr "closes descriptors it received, and the one a handler returned". Descriptor exhaustion under GC pressure itself was not reproduced.
- Residual risk / behaviour change: a handler that keeps a received fd beyond the call, or returns a cached descriptor it still uses, must `dup` it (documented in privsep/README.md).
#### SBX-16 Smaller items
- Severity: info
- Status: partly-fixed
- Where / what:
  - src/freebsd/capsicum/capability.cr:47 `Right::MmapX` is `(1<<57)|0x20`; /usr/include/sys/capsicum.h:102 defines `CAP_MMAP_X` as `CAP_MMAP | CAP_SEEK | 0x20`. Requesting `:mmap_x` alone grants fewer rights than the kernel macro (fails closed, but surprising).
  - src/freebsd/privsep/wire.cr:95 and 168-179: the receive buffer is `HEADER_SIZE + max_frame + 1`; a record of exactly that size arrives whole with `MSG_EOR`, so a payload of `max_frame + 1` bytes is accepted. The send side enforces `max_frame` (108), so only a hostile peer sees the extra byte.
  - src/freebsd/casper/syslog.cr:84-93 and 96-107: `openlog(ident, ..., facility)` and the per-call `facility` are callable from the sandbox, so a compromised body can log under any program name and any facility (`Auth`, `AuthPriv`, `Kern`). `Service::Syslog` has no limit API.
  - src/freebsd/casper/helper.cr:538-540: handler exception messages are returned verbatim to the client (`RemoteError`), unlike privsep which defaults to "internal error".
  - src/freebsd/casper/net.cr:64-66 and 67 doc: "Operations not selected here keep their current limit (initially: unrestricted)". sandbox/define.cr:105-108, 707 and sandbox/README.md:78 state the opposite for `bind` (a `net`/`connect_dns` policy never grants Bind, so bind is rejected). One of the two statements is wrong; I did not verify libcap_net's semantics.
- Control: (1) `Right::MmapX` is now `CAP_MMAP | CAP_SEEK | 0x20` like the kernel macro (capsicum/capability.cr). (2) The receive path rejects a payload of `max_frame + 1` bytes (`Wire#parse_frame`, wire.cr). (3) `Service::Net::Mode` doc corrected to say the mode is an allow-list (net.cr); this matches the observed bind behaviour the Sandbox code already relied on, but libcap_net's internals were not read. (4) syslog ident/facility and the verbatim `RemoteError` text of `Casper::Helper` are not changed.
- Test: spec/capsicum "mmap_x carries the rights of CAP_MMAP_X (mmap and seek)"; spec/privsep "refuses a record whose payload is one byte above max_frame" and "accepts a record of exactly max_frame bytes".
- Residual risk / behaviour change: `:mmap_x` alone now also grants mmap and seek (as the C macro does). A compromised body can still log under any ident/facility through `Service::Syslog` (no limit API in libcap_syslog) and helper exception messages still reach the client verbatim (documented trust: the helper is the trusted end; `Helper` has no `expose_errors` switch).
### Not reviewed / limits
- The behaviour of libcasper, libcap_fileargs/net/sysctl/pwd/grp/syslog and libbsm internals (enforcement of fileargs exact-match, net limit semantics, `MAX_AUDIT_RECORDS` use in `au_open`) was taken from the headers and the bindings; the libbsm and libcap sources are not on this host.
- Deep nvlist nesting: libnv `nvlist_unpack` is iterative (checked in /usr/src/sys/contrib/libnv/nvlist.c:1098-1225), and a nesting depth of 20000 (1.2 MB) unpacked and destroyed cleanly in a C test on a 512 MB stack. I did not test the 8 MB Crystal fiber stack. The only recursive Crystal code is `PullParser#to_h`, which these areas do not call on untrusted data.
- Kernel behaviour (capability inheritance on `accept`, `O_RESOLVE_BENEATH` corner cases, `PROC_TRACE_CTL` persistence across `setuid`) was not tested. The test VM was not used.
- `src/freebsd/casper/codec/json.cr` and `yaml.cr` (optional codecs), `casper/integrate/{dns,net,log}.cr` bodies beyond the hooks, and the READMEs' example code were only skimmed.
- Spec files were not read. Nothing was executed against the repo.


## Networking: net, netlink, netgraph

Scope: every .cr file in the listed paths (about 7000 lines) plus net/README.md and netgraph/README.md claims. Read-only review. This area has no filesystem writes, no process execution and no network parsing of remote data. The relevant classes are fd handling, privilege retention, secret handling, kernel-reply parsing and a few fail-open or fail-unsafe behaviours.

### Controls already in place
- src/freebsd/net/lib_net.cr:172-178 `Net.copy_name` rejects empty, over-long (>= IFNAMSIZ) and NUL-containing names, zero-fills the target; every ioctl struct name goes through it.
- src/freebsd/net/lib_net.cr:181-187 `Net.read_name` bounds the scan to IFNAMSIZ (no unterminated C string read).
- src/freebsd/net/lib_net.cr:150-169 ioctl retries only on EINTR, always closes its own socket (`ensure`), errors raise typed exceptions (no silent failure).
- src/freebsd/netlink.cr:33,200-201,223-225 SO_RCVTIMEO of 30 s on every netlink request, so a reply that never arrives raises ETIMEDOUT instead of hanging forever.
- src/freebsd/netlink.cr:129-140 `parse_attrs` validates attribute length (`length < 4`, `offset + length > bytes.size`) before slicing; all slicing uses bounds-checked `Slice#[]`.
- src/freebsd/netlink.cr:230-238 reply parser checks `length >= HEADER` and `offset + length <= chunk.size`, ignores replies whose seq does not match the request.
- src/freebsd/netlink.cr:251 netlink socket closed in `ensure` (not for scoped vnet sockets, by design).
- src/freebsd/net/monitor.cr:145-153 same header/length validation for multicast messages; monitor.cr:120-123 ENOBUFS counted, not fatal.
- src/freebsd/net/vnet.cr:140-145 child checks `security.jail.vnet` after `jail_attach` and refuses jails that share the host stack (OP_NO_VNET).
- src/freebsd/net/vnet.cr:131-172 child does only syscalls then `_exit`; vnet.cr:197-199 parent closes received fds and raises unless exactly two fds and a success op arrive.
- src/freebsd/net/vnet.cr:120-129 `close` is idempotent, `use` refuses a closed vnet (vnet.cr:94).
- src/freebsd/net/address.cr:25-27,36-37 addresses parsed by inet_pton (not by string splitting), prefix range-checked; MACAddress.parse checks 6 fields of 1-2 hex chars (address.cr:67-71).
- src/freebsd/net/nv_ioctl.cr:20-30 packed nvlist requests are wiped with `explicit_bzero` before free (may carry keys); wireguard.cr:538 wipes the SIOCGWG reply buffer; wireguard.cr:582 same for SIOCSWG.
- src/freebsd/net/nv_ioctl.cr:69-87 `NV.sockaddr` checks address length (4/16) against the family; nv_ioctl.cr:116 and group.cr/pfsync.cr:249-264 grow buffers only up to a cap (4 MiB / 1 MiB), reply slices are bounds-checked.
- src/freebsd/net/ovpn.cr:33,468 request size capped at OVPN_MAX_REQUEST_SIZE (4096) before the ioctl; ovpn.cr:298-306 key id range, cipher key size and nonce tail size are validated against the cipher; ovpn.cr:135-137 `KeyDirection#inspect` hides the key, `wipe` exists (ovpn.cr:140).
- src/freebsd/net/wireguard.cr:84-92 keys from `Random::Secure`; wireguard.cr:132-134 `Key#inspect` hides secrets; wireguard.cr:75-80 base64 key parsing requires exactly 44 chars and 32 decoded bytes.
- src/freebsd/net/wireguard.cr:405,435,453 wg-quick keys that run commands (`PostUp`, `PreUp`, `PreDown`, `PostDown`, `Table`, `DNS`, `SaveConfig`) are rejected, unknown sections/keys are errors; a config file can never execute anything.
- src/freebsd/net/interface.cr:442-444 `Net.clone` restricts `kind` to `\A[a-z][a-z0-9_]*\z` before it becomes a module name (`if_<kind>`) and an interface name.
- src/freebsd/net/group.cr:36 group names validated (no trailing digit), spec/route DSLs validate addresses before changing anything (route.cr:465-473, spec.cr:299).
- src/freebsd/net/pfsync.cr:98-100,116,129,163-168 pfsync device name, maxupd, version and syncpeer (host address only) validated.
- src/freebsd/net/vxlan.cr:153-243 VNI, ports, TTL, timeout, table size, host-only addresses, multicast/unicast classification validated.
- src/freebsd/netgraph/node.cr:147-161 `check_path!` (non-empty, < NG_PATHSIZ, no NUL) and `fixed` (names < size, no NUL, no whitespace/`.`/`:`/`[`/`]`) guard every string put in a fixed-size C buffer; netgraph/node.cr:164-176 `strnlen`/`read_fixed` bound fixed-buffer reads.
- src/freebsd/netgraph/node.cr:90,75 text messages and node names are passed to libnetgraph as the argument of `"%s"`, never as the format string.
- src/freebsd/netgraph/node.cr:249-251 nodes are addressed by id (`[1a]:`), so a rename between lookup and use cannot redirect a message to another node.
- src/freebsd/netgraph/ascii.cr:161-173 `Netgraph.quote` escapes `"` and `\` and newline for string arguments; typed.cr:83,272 VLAN ids and IPv4 addresses validated (`Socket::IPAddress.valid_v4?` verified strict: rejects trailing text, newline, leading zeros) before interpolation into text messages; numeric arguments are typed `Int`.
- src/freebsd/netgraph/bridge.cr:218-220,125 `Netgraph.ether` checks the node type is `ether` and then uses its id path.
- src/freebsd/netgraph/data_hook.cr:123 receive buffer size is a bounded parameter (default 64 KiB); receive uses a read timeout, non-blocking fd.

### Findings

#### NET-1 Long-lived privileged sockets are created without CLOEXEC and leak into exec'd children
- Severity: medium
- Status: fixed
- Where: src/freebsd/net/vnet.cr:146,150-151 (child creates netlink + dgram sockets, no CLOEXEC), vnet.cr:185 (`recvmsg(..., 0)`: no MSG_CMSG_CLOEXEC, so the received copies are inheritable); src/freebsd/net/monitor.cr:88,99 (`socket(AF_NETLINK, SOCK_RAW, ...)` then `IO::FileDescriptor.new(fd)`); src/freebsd/netgraph/data_hook.cr:34 (`dup(fd)` clears FD_CLOEXEC by definition); src/freebsd/netgraph/node.cr:26 (`NgMkSockNode` control + data sockets, flags set by libnetgraph, not verified); src/freebsd/netlink.cr:193 (per-request sockets, short-lived).
- Class: privilege and sandboxing (fd leak across fork/exec)
- Attacker / precondition: a root process uses `Vnet`, `Net.monitor` or `Netgraph::Socket/DataHook`, then (as the library itself documents with `freebsd/privdrop` / `Sandbox`) drops privileges and execs, or spawns a less-privileged helper via `Process.run`. Whoever controls that child's code gets the fd.
- Impact: the inherited fd keeps root's rights. Verified in the kernel source: netlink privilege checks use the socket's creation-time credential (`nlp_has_priv` -> `priv_check_cred(nlp->nl_socket->so_cred, ...)`, /usr/src/sys/netlink/netlink_glue.c:86-89), so a leaked NETLINK_ROUTE socket still lets an unprivileged child add/remove routes, addresses, interfaces and change links (inside the jail's vnet for `Vnet` fds). ng_socket checks `PRIV_NETGRAPH_CONTROL` only at attach (/usr/src/sys/netgraph/ng_socket.c:199), so a leaked netgraph control socket keeps full node control.
- Evidence: no `SOCK_CLOEXEC`/`O_CLOEXEC`/`FD_CLOEXEC` anywhere under net/, netgraph/, netlink.cr (grep). Experiment: `IO::FileDescriptor.new(raw_socket_fd).close_on_exec?` returns `false` (Crystal 1.22.2), so Crystal's wrapper does not add it. Crystal's own `Process.run` does not close non-CLOEXEC fds.
- Fix: open sockets with `SOCK_CLOEXEC` (type `3 | 0x10000000` for netlink, `2 | 0x10000000` for dgram), pass `MSG_CMSG_CLOEXEC` (0x40000) to `recvmsg` in `Vnet.receive`, call `fcntl(fd, F_SETFD, FD_CLOEXEC)` after `dup` in `DataHook.reader` and on `NgMkSockNode` results; or set `IO::FileDescriptor#close_on_exec = true` in Monitor.
- Control: every long-lived socket is close-on-exec. Netlink sockets use `SOCK_RAW | SOCK_CLOEXEC` (netlink.cr `SOCK_CLOEXEC`, transact; net/monitor.cr open_socket). `Vnet`'s child creates its sockets with `SOCK_CLOEXEC` and the parent receives them with `MSG_CMSG_CLOEXEC` (net/vnet.cr). `DataHook.reader` copies the fd with `fcntl(F_DUPFD_CLOEXEC)` instead of `dup` (netgraph/data_hook.cr), and `Netgraph::Socket#initialize` sets `FD_CLOEXEC` on the control and data fds libnetgraph returns (netgraph/node.cr).
- Test: spec/net/security_spec.cr "close-on-exec descriptors (NET-1)" (monitor socket, DataHook.reader copy); spec/netgraph/netgraph_root_spec.cr "gives up on a message that is never answered and keeps the control socket close-on-exec" (root, F_GETFD on control/data). The Vnet received fds are not covered by a spec (needs root and a vnet jail).
- Residual risk / behaviour change: SOCK_CLOEXEC on AF_NETLINK/AF_UNIX relies on the generic socket(2) path (documented in socket.h, checked in this host's headers; not exercised against a kernel here). Sockets handed to other code (`Netlink.using`, `Vnet#socket_fd`) are the caller's to keep out of children.
#### NET-2 Routes#apply rollback deletes replaced routes instead of restoring them
- Severity: low
- Status: fixed
- Where: src/freebsd/net/route.cr:476-486 (`apply` rescue), route.cr:447 (`default` always uses `replace: true`), route.cr:403-405 (`set_default_route`)
- Class: authorization/fail-unsafe (non-atomic change, "all or nothing" claim at route.cr:407 is not true for replacements)
- Attacker / precondition: not an attacker issue; a privileged caller applies a route block in which a later entry fails (bad interface, EEXIST, ...).
- Impact: `add_routes { default "192.0.2.1"; route "10.0.0.0/8", via: "bad" }` replaces the existing default route, the second entry fails, the rescue then runs `Net.delete_route(route)` on the new default, so the host ends up with no default route and the original one is gone (loss of remote connectivity for a remote admin or a firewall host).
- Evidence: `add_route(replace: true)` uses NLM_F_REPLACE (route.cr:370-371), nothing records the previous route; rescue only calls `delete_route` and swallows its errors (`rescue nil`).
- Fix: before a `replace: true` add, read the existing route (`Net.route?`) and, on rollback, re-add it (or document that replacement routes are not rolled back and correct the comment at route.cr:407).
- Control: `Routes#apply` reads the route a `replace: true` entry is about to replace (`Net.previous_route`) and, if a later entry fails, puts it back (`Net.restore_route`: single path, multipath with all nexthops, or nexthop object) instead of deleting the replacement; routes that were new are deleted as before (net/route.cr). Undo is best effort and swallows errors so the original error is raised. The "all or nothing" doc comment now says "undone (a replaced route is restored)".
- Test: spec/net/route_root_spec.cr "puts a replaced route back when a later entry of the set fails" (root only; not run here, no root).
- Residual risk / behaviour change: not atomic against concurrent route changes between the read and the add; a restore that itself fails is silent. Unknown route attributes beyond gateway/interface/kind/mtu/weight/nexthops are not restored.
#### NET-3 Key material survives in unwiped heap copies; README implies the caller can wipe it
- Severity: low
- Status: partly-fixed
- Where: src/freebsd/nvlist/builder.cr:61,163-167 (called from src/freebsd/net/wireguard.cr:377,383,389 and ovpn.cr:318-319): keys are copied into a libnv nvlist, freed by `nvlist_destroy` without wiping. src/freebsd/net/wireguard.cr:121 (`to_slice` dup, never wiped), 111 (`Key.new` copies), 532-537 (`nvlist_unpack` copy of the reply, which holds the private key, destroyed unwiped; only `buffer` is wiped), 364-372 and 77 (`Settings.load` keeps the whole config text, including `PrivateKey`, in a Crystal String; `Base64.decode` result also unwiped). src/freebsd/net/ovpn.cr:126-127 (`KeyDirection.new` dups, so wiping the caller's own buffers does not touch the stored copy and vice versa). net/README.md:530.
- Class: network/crypto (credential/key handling and zeroization)
- Attacker / precondition: local attacker who can read freed process memory (core dump, swap, ptrace as same uid, /proc-style reads, later heap reuse bug).
- Impact: WireGuard private/preshared keys and OpenVPN data-channel keys remain in memory after the call although `NV.pack` (nv_ioctl.cr:28) and the SIOCGWG buffer (wireguard.cr:538) are wiped, which suggests they are meant to be gone.
- Evidence: grep of /usr/src/sys/contrib/libnv/bsd_nvpair.c finds no bzero/explicit_bzero, so libnv does not wipe on destroy (verified by search, not by dumping memory). README line 530 says "Key material is only as long-lived as your `KeyDirection`s: call `wipe`", which is not accurate.
- Fix: wipe the nvlist's copy (build with `nvlist_add_binary`, then walk and `explicit_bzero` the binary payloads before `nvlist_destroy`, or `nvlist_set_flags` is not enough); keep keys as one object that wipes on `close`/`finalize`; correct the README sentence.
- Control: the nvlist copy libnv keeps of key material is now wiped: `NV.wipe` / `NV.wipe_nvlist` walk the nvlist (nested lists included) and `explicit_bzero` every binary payload; called from `NV.pack` (pfsync, ovpn), from `configure_wireguard`, and on the SIOCGWG reply nvlist before it is destroyed (net/nv_ioctl.cr, net/wireguard.cr). The README sentence that implied the caller can wipe everything was replaced with an accurate description (net/README.md).
- Test: none automatic (needs a kernel and memory inspection); compiled and type-checked, existing specs pass.
- Residual risk / behaviour change: `WireGuard::Key` / `KeyDirection` keep their own copies, `Key#to_slice` dup, `Base64.decode` results and the config text in a Crystal String are not wiped (Crystal strings cannot be wiped reliably). The wiper reads libnv's pointer via `nvlist_get_binary`; unverified on a live system.
#### NET-4 Netgraph reply handling trusts the next message on the control socket and has no wait bound
- Severity: low
- Status: fixed
- Where: src/freebsd/netgraph/node.cr:51-62 (`send` with `reply: true`), node.cr:93-109 (`ascii`), node.cr:188-194 (`nodes`), data_hook.cr:96, node.cr:265-277 (`hooks`)
- Class: memory safety (unchecked counts) / resource exhaustion (blocking forever)
- Attacker / precondition: another privileged netgraph user, or a node type that sends unsolicited messages to our socket node, or a node that does not answer a message flagged as expecting a reply. Needs root to use netgraph at all.
- Impact: (a) The reply to a request is taken as "the next message received": the token/cookie/command of the message header is never compared with the request. An unsolicited message with a short `arglen` is parsed as a `Nodeinfo`/node list: `nodes` (node.cr:189-192) uses `count` from the data to index `data.to_unsafe + 4 + index * size` and `hooks` (node.cr:270-275) uses `info.hooks`, without checking they fit in `data.size`, giving a heap over-read (up to 4G entries, crash or leak of heap bytes into node names). (b) `NgAllocRecvMsg`/`NgAllocRecvAsciiMsg` block with no timeout and the socket mutex held (`@lock.synchronize`), and the control socket is blocking, so `Node#msg(..., reply: true)` (the default) with a command that produces no reply (for example "setpersistent" as documented in node.cr:82-83) hangs the whole single-threaded runtime forever.
- Evidence: node.cr:46-63 never reads `header.token`, `typecookie` or `cmd` from the reply; node.cr:191-193 and 272-273 have no size check; no poll/timeout in node.cr.
- Fix: compare `header.token` with the token returned by `NgSendMsg` (it returns the token) and discard other messages; check `4 + count * size <= data.size` and `head + info.hooks * size <= data.size`; `poll(2)` the control fd with a timeout before the receive call.
- Control: `Socket#send(reply: true)` and `#ascii` keep the token `NgSendMsg`/`NgSendAsciiMsg` return and `receive_reply` discards any message whose `header.token` differs (netgraph/node.cr). Each wait uses `poll(2)` on the control fd bounded by `Socket#reply_timeout` (default 30 s, overall deadline); on expiry a `SystemError` with ETIMEDOUT is raised. The reply's `arglen` must lie inside the received length, and `Netgraph.nodes` / `Node#hooks` check that `count * size` fits the delivered bytes before indexing.
- Test: spec/netgraph/netgraph_root_spec.cr "gives up on a message that is never answered ..." (root only, not run here). The bounds checks have no unit spec (no seam to inject a short reply without the kernel).
- Residual risk / behaviour change: a command that never replies now raises after 30 s instead of hanging (the poll runs with the socket mutex held, as before). The ascii path still trusts libnetgraph's conversion.
#### NET-5 Cipher "none" is accepted from strings, silently producing an unencrypted data channel
- Severity: low
- Status: fixed
- Where: src/freebsd/net/ovpn.cr:111-116 (`Cipher.lookup` accepts "none"), ovpn.cr:299-300 (key size checks skipped for none), ovpn.cr:315-317 (no key/iv sent), ovpn.cr:360-367 (`new_key` takes a String)
- Class: network/crypto (downgrade)
- Attacker / precondition: a caller that builds the cipher from configuration or negotiated peer data (`new_key(peer, id, cipher_name_from_config, ...)`); whoever controls that string can turn the tunnel into a null cipher. Needs root to call the API.
- Impact: `new_key` with "none" is accepted without any extra acknowledgement, the kernel then forwards user data unencrypted/unauthenticated.
- Evidence: lines above; the only gate is `cipher.none?` which skips validation.
- Fix: require an explicit keyword (for example `allow_none: true`) for `Cipher::None`, or have `lookup` reject "none" unless asked.
- Control: `Ovpn::Device#new_key` raises `InvalidError` for `Cipher::None` (from enum, symbol or "none") unless `allow_none: true` is passed (net/ovpn.cr). `Ovpn.key_nvlist` (nodoc) is unchanged.
- Test: spec/net/security_spec.cr "Ovpn cipher none (NET-5)"; spec/net/ovpn_root_spec.cr updated to pass `allow_none: true`.
- Residual risk / behaviour change: callers that use cipher none must add `allow_none: true`.
#### NET-6 Public `IPAddress.new` does not validate byte length against the family
- Severity: low
- Status: fixed
- Where: src/freebsd/net/address.cr:11-12 (unchecked constructor), address.cr:42-47 (`inet_ntop` reads 4 or 16 bytes from `@bytes` according to `@family`); callers that build from kernel data: wireguard.cr:237-239, route.cr:214,222, neighbor.cr:73 (these ones check size first); also address.cr:25 (`inet_pton` on a Crystal String with an embedded NUL parses only the part before the NUL)
- Class: memory safety (Pointer use without bounds)
- Attacker / precondition: library user (or a future caller) constructing `IPAddress.new(AF_INET6, 4_bytes, 128)`; wireguard.cr:236-240 passes kernel-provided `ipv4`/`ipv6` binaries without size check (the kernel itself is trusted).
- Impact: `#ip`/`#to_s` read 12 bytes past a 4-byte buffer, copying heap bytes into the returned string.
- Evidence: `inet_ntop(@family, @bytes.to_unsafe, ...)` with no `@bytes.size` check. I did not execute it (would need a FreeBSD run), reasoning from the code.
- Fix: validate `bytes.size == (family == AF_INET6 ? 16 : 4)` and `0 <= prefix <= size*8` in `initialize`; reject strings containing NUL in `parse`.
- Control: `IPAddress#initialize` requires family AF_INET/AF_INET6, 4/16 bytes and a prefix in 0..bits (InvalidError otherwise); `IPAddress.parse` rejects text containing NUL (net/address.cr).
- Test: spec/net/security_spec.cr "IPAddress (NET-6)".
- Residual risk / behaviour change: constructing an IPAddress from kernel data with an out-of-range prefix now raises instead of storing it.
#### NET-7 WireGuard config loaders read a key file without checking mode, ownership or symlinks
- Severity: info
- Status: fixed
- Where: src/freebsd/net/wireguard.cr:371-373 (`Settings.load` -> `File.read(path)`), wireguard.cr:597-603 (`load_wireguard_config`), spec.cr:202-207 (`wireguard_config`)
- Class: filesystem (world-readable secrets, symlink following on read)
- Attacker / precondition: a config file with `PrivateKey` that is world/group readable or whose path is controlled by a lower-privileged user (symlink to another file, which is then parsed; parse errors include the offending line number only, not content).
- Impact: a world-readable key file is used without warning (wg-quick warns), a symlinked/replaceable path lets a user substitute their own key and peers into a root caller's tunnel. The library only reads files, it never writes keys.
- Evidence: no `File.info`, no `O_NOFOLLOW`; `File.read` follows symlinks.
- Fix: optionally open with `File.open` after `File.info(path, follow_symlinks: false)` and refuse mode `& 0o077 != 0` or non-root owner (as an opt-out-able default).
- Control: `WireGuard::Settings.load` (and thus `load_wireguard_config`, `Spec#wireguard_config`) reads with `SafeFS.read_file` (no following of a symlink in the last component, regular file only, 1 MiB limit). If the text has a `PrivateKey` or `PresharedKey` line, the file must have no group/other permission bits and be owned by root or the real uid (checked with `File.info(follow_symlinks: false)`), else `InvalidError` (net/wireguard.cr, net/spec.cr).
- Test: spec/net/security_spec.cr "WireGuard key files (NET-7)" (0644 refused, 0600 loads, no-key 0644 loads, symlink refused); existing specs now write key files with mode 0600.
- Residual risk / behaviour change: key files with mode wider than 0600 are refused by default; opt out with `check_permissions: false` (symlink refusal stays). Mode check uses a path stat after the read (small TOCTOU window); it compares against the real uid (Crystal LibC has no geteuid).
#### NET-8 Netlink requests block the runtime thread and ignore truncated datagrams
- Severity: info
- Status: partly-fixed
- Where: src/freebsd/netlink.cr:212,220 (blocking `send`/`recv` on a blocking socket), netlink.cr:218-235 (256 KiB buffer; `recv` flags 0, MSG_TRUNC not checked)
- Class: resource exhaustion
- Attacker / precondition: a busy or wedged kernel netlink handler; a dump datagram larger than 256 KiB.
- Impact: every `Net.*` call blocks all fibers for up to 30 s per `recv` (the timeout is per recv, not per request, so a trickling dump can take unboundedly long); a datagram larger than the buffer is cut, the loop `break`s at line 235 and continues reading, so a dump can come back incomplete without an error. I could not verify that the kernel produces datagrams above 256 KiB.
- Evidence: lines above.
- Fix: pass `MSG_TRUNC` (0x20) and raise when `received > buffer.size`; enforce an overall deadline across the loop; consider using the event loop (non-blocking socket) as Monitor does.
- Control: `Netlink.transact` receives with `recvmsg` and raises `Error` (EMSGSIZE) when the datagram was truncated (`MSG_TRUNC` in `msg_flags`, 0x10: the finding named 0x20, which is wrong on FreeBSD), and enforces an overall `TOTAL_TIMEOUT` (5 min) across a dump on top of the 30 s per-recv timeout (netlink.cr).
- Test: none (needs an oversized kernel datagram).
- Residual risk / behaviour change: requests still block the runtime thread (blocking socket); only the monitor uses the event loop. Truncation detection is unverified against the kernel.
#### NET-9 Caller-controlled strings reach kernel module loading and netgraph paths without validation
- Severity: info
- Status: partly-fixed
- Where: src/freebsd/net/interface.cr:441-449 (`Net.clone` loads `if_<kind>`; the regex limits it to `[a-z][a-z0-9_]*` but any `if_*` module on disk can be loaded), src/freebsd/netgraph/bridge.cr:49 (`Bridge.find(name)` builds `"#{name}:"` without `Netgraph.fixed`), bridge.cr:218 (`Netgraph.ether(interface)` builds `"#{interface}:"`; later steps use the id path), node.cr:199-200 (`node?`)
- Class: authorization / injection into a kernel-interpreted name
- Attacker / precondition: a caller that forwards untrusted strings (for example from an API or config) to `Net.create(kind)` or `Bridge.find/ether`.
- Impact: untrusted `kind` can trigger loading of any `if_*` kernel module present (needs root anyway); untrusted names containing `:` or `.` address other nodes/hooks by path (`foo:bar.`), though node type checks in `ether`/`Bridge.find` limit what is returned.
- Evidence: lines above; `Bridge.create` does validate via `fixed` (bridge.cr:29), `find` does not.
- Fix: run `Netgraph.fixed(name, NG_NODESIZ, ...)` in `Bridge.find` and for interface names in `Netgraph.ether`; keep an allow-list of cloner kinds if `kind` can be untrusted.
- Control: `Netgraph::Bridge.find` and `Netgraph.ether` validate the name with `Netgraph.fixed` (no `:`, `.`, whitespace, brackets, NUL) before building `"name:"` (netgraph/bridge.cr). `Net.clone` keeps its shape check; its doc now warns not to pass untrusted `kind`.
- Test: spec/net/security_spec.cr "netgraph names (NET-9)".
- Residual risk / behaviour change: `Net.create(kind)` with an untrusted kind can still load any `if_*` module (root only); accepted, callers must allow-list. `Netgraph.node?(path)` still takes real paths by design.
#### NET-10 Vnet.open forks the Crystal process directly
- Severity: info
- Status: fixed
- Where: src/freebsd/net/vnet.cr:55,62-65
- Class: privilege and sandboxing (fork in a possibly multi-threaded runtime)
- Attacker / precondition: caller builds with `-Dpreview_mt`/default multi-threaded runtime (the project requires `-D without_mt` elsewhere).
- Impact: the child runs Crystal code (`Errno.value`, `StaticArray`, `LibC.sysctlbyname`) after `fork` with other threads gone; deadlock on a held allocator/GC lock is possible, so `Vnet.open` can hang under MT. Not exploitable, availability only.
- Evidence: raw `LibC.fork`, no `without_mt` guard in vnet.cr.
- Fix: add `{% raise "Vnet requires -D without_mt" if flag?(:preview_mt) %}` or use `posix_spawn`/a helper.
- Control: `Net::Vnet.open` has `{% raise ... unless flag?(:without_mt) %}` inside its FreeBSD branch, so it compiles only with `-D without_mt` (net/vnet.cr); doc comment states it.
- Test: none (compile-time guard; every spec run uses `-D without_mt`).
- Residual risk / behaviour change: programs that call `Vnet.open` / `Net.in_vnet` / jail helpers using them without `-D without_mt` now fail to compile.
#### NET-11 pfsync state synchronisation has no authentication (documentation)
- Severity: info
- Status: fixed
- Where: src/freebsd/net/pfsync.cr:105-111, net/README.md:461
- Class: network/crypto
- Attacker / precondition: an attacker on the sync network.
- Impact: pfsync(4) offers no authentication of its own in recent releases (not verified against the kernel source here); the default is multicast `224.0.0.240`, which any host on the segment can inject into. The README only mentions ipsec's `enc0` as an example.
- Evidence: default group constants pfsync.cr:42-43; no warning in the docs.
- Fix: state in the docs that the sync link must be a dedicated or IPsec-protected network.
- Control: documentation only: net/README.md pfsync section and `PfSync::Settings#syncpeer` doc say pfsync has no authentication or encryption and must run on a dedicated link or IPsec.
- Test: none (docs).
- Residual risk / behaviour change: the library cannot add authentication.
### Not reviewed / limits
- Kernel behaviour was only checked where stated (netlink `so_cred` privilege check, ng_socket attach check, libnv has no bzero). libnetgraph's sources are not installed here, so its socket flags and `NgAllocRecvAsciiMsg` NUL-termination (node.cr:101-105) are unverified.
- No code was run against the kernel (no root, no VM used): ioctl struct layouts (spec/netgraph/layout_spec.cr, lib_net.cr offsets) and ioctl numbers were not re-derived from headers.
- net/bridge_vlan.cr, bridge.cr member/STP logic, nexthop_object.cr and neighbor.cr were read for parsing and bounds only; all slicing is bounds-checked, no Pointer arithmetic on untrusted lengths besides NET-4.
- Netlink multicast message authenticity (Monitor) is assumed to be guaranteed by the kernel; messages are not otherwise validated beyond the header and attribute lengths.


## Firewall and tuning: pf, dummynet, sysctl

Method: read of pf/device.cr, netlink.cr, table.cr, ruleset.cr, status.cr, address.cr, format.cr, dummynet_target.cr, parts of dsl.cr/ether.cr/rule_netlink.cr, all of dummynet/api.cr, sysctl/api.cr, sysctl/oid.cr, and the three READMEs. Nothing was run. No process execution, no filesystem writes and no temp files exist in these areas, so the file-system and exec classes do not apply. pf rules are sent as structured nvlist or netlink attributes, never as pf.conf text, so text injection into rules does not apply.

### Controls already in place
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
- src/freebsd/dummynet/api.cr:56-64,219-223 pipe, queue and scheduler numbers, bandwidth, burst, delay, buckets, weight, lmax, priority and queue sizes are range-checked before the `to_u32`/`to_i32` conversions (`check_number`, `check_range`, api.cr:~290-300). The float parameters (packet_loss, red) use comparisons that reject NaN (api.cr:403-405,413-420).
- src/freebsd/dummynet/api.cr:316-322 the scheduler type name is limited to 15 bytes, so `name_bytes` never overruns.
- src/freebsd/dummynet/types.cr:32-39 `Mask` fields are range-checked.
- src/freebsd/dummynet/api.cr:455-471 `fetch` grows its buffer geometrically and stops at 64 MiB.
- src/freebsd/dummynet/api.cr:473-480 `each_object` bounds-checks `header.len` against the reply size before slicing.
- src/freebsd/dummynet/api.cr:482-486 `read` zero-fills the struct and copies at most `sizeof(T)` bytes.
- src/freebsd/dummynet/api.cr:440-447 the raw socket is closed in `ensure`.
- src/freebsd/dummynet/api.cr:263-290 deletes first check that the object exists. Out-of-range numbers return nil and then raise NotFound.
- src/freebsd/sysctl/api.cr:14-24 `mib` is limited to CTL_MAXNAME entries, and an empty name is rejected.
- src/freebsd/sysctl/api.cr:122-130 `set` refuses nodes, read-only OIDs and boot-only tunables.
- src/freebsd/sysctl/api.cr:244-256 `set` checks that the value kind matches the OID kind (integer, string, bytes) and that integers fit the kind's range (Int128 comparison) before writing.
- src/freebsd/sysctl/api.cr:196-204 struct accessors verify the struct name and the minimum size before indexing.
- src/freebsd/sysctl/api.cr:332-346 `read` sizes the buffer with a margin and retries on ENOMEM (capped at 1<<30). `query` (api.cr:308-328) is capped at 1<<20.
- The kernel enforces authorization (root, securelevel, jail flags) for every operation here. The READMEs state this (pf/README.md:12-13, dummynet/README.md:14,154, sysctl/README.md:88,101). The code maps EPERM to `PermissionError` rather than ignoring it.

### Findings
#### PF-1 Embedded NUL accepted in rule strings and in IP text (validation/kernel mismatch)
- Severity: low
- Status: fixed
- Where: src/freebsd/netlink.cr:161-165 (`attr_string`, used by pf/rule_netlink.cr:125-126,164-170 and pf/ruleset.cr:128,277-284); pf/address.cr:339-340 and pf/ether.cr:117-143 (nvlist `string` for ifname, tblname, tagname, bridge_to, match_tagname); pf/dsl.cr:94-103 (`on`), 299-303 (`label`), tag/tagged setters; pf/address.cr:173-181 (`parse_ip` passes the full String to `inet_pton`)
- Class: parsing untrusted input
- Attacker / precondition: a caller that builds rules from untrusted strings, for example a jail name or tenant tag used as an interface, label, tag or table name. The attacker supplies `"em0\0..."` or `"1.2.3.4\0junk"`.
- Impact: the library's length check (`bytesize`) counts the bytes after the NUL, but the kernel or libnv reads a C string and stops at the NUL. The accepted value differs from the one the caller checked or logged. `inet_pton("1.2.3.4\0evil")` returns success, so `TableAddress.parse` and `Address.parse` accept it. This is not memory corruption. It is an allowlist or audit bypass. `PF.copy_name` (device.cr:121) already rejects NUL for the ioctl paths, so the behaviour is inconsistent.
- Evidence: `attr_string` copies `value.bytesize + 1` bytes with no NUL check. `on` and `label` check only the length. `parse_ip` calls `LibPF.inet_pton(..., text, ...)`, which takes `text.to_unsafe`, and the C function stops at the first NUL.
- Fix: add one `raise ArgumentError/InvalidError if value.includes?('\0')` in `Netlink.attr_string` and in the nvlist `string` builder. Add the same check in `Address.parse_ip` and the DSL `on`/`label`/`tag` helpers, reusing the check from `PF.copy_name`.
- Control: `PF.check_text!` (pf/device.cr) raises `PF::InvalidError` for a NUL byte. `PF::Netlink.attr_string` (pf/netlink.cr) calls it before delegating to `FreeBSD::Netlink`, so every pf netlink string is checked without editing netlink.cr. All pf nvlist strings go through `PF.nv_string` (address.cr, ether.cr, ruleset.cr, state.cr) which checks first. `Address.parse_ip` raises ArgumentError on NUL (address.cr), the DSL `on`, `label`, `tag`, `tagged` record a rule problem (dsl.cr).
- Test: spec/pf/hardening_spec.cr "refuses NUL bytes in netlink strings and nvlist strings (PF-1)", "refuses NUL bytes in addresses and DSL names (PF-1)"
- Residual risk / behaviour change: a NUL in a name now raises where it used to be silently truncated by the kernel. Port service names given to getservbyname are not NUL-checked (low value). shared NVList::Builder#string itself is unchanged (not my area); pf uses PF.nv_string.
#### PF-2 Anchor names: only the leading '/' is rejected, '..' and '//' pass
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
- Residual risk / behaviour change: kernel resolution of `../` was not verified; the library now never sends it. Names that formerly passed with `//`, trailing '/', `.`/`..` now raise InvalidError/RuleError. `Table.*(anchor:)` and `Ethernet` anchor arguments are not routed through check_anchor! (only NUL/length via copy_name/nv_string).
#### PF-3 Transaction rollback errors are swallowed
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
#### PF-4 Default `anchor: ""` means the whole firewall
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
#### PF-5 The /dev/pf descriptor outlives privilege drops and is inherited by fork() children
- Severity: low
- Status: accepted
- Where: src/freebsd/pf/device.cr:5,34-44 (cached `@@fd`; closed only by an explicit `PF.close`)
- Class: privilege and sandboxing (fd leak)
- Attacker / precondition: a program that opens pf as root, then drops privileges or forks a worker (`fork`/`pdfork` without exec, which the project uses, see CLAUDE.md) and runs less trusted code in it.
- Impact: the unprivileged process still holds a read-write /dev/pf descriptor, so it can still change the firewall with ioctls. O_CLOEXEC protects only across exec. Conversely, after `cap_enter` the lazy `open` fails, because /dev/pf is outside the sandbox, so pf calls have to happen before entering capability mode.
- Evidence: the fd is stored in a class variable and never closed automatically. `PF.close`'s docs mention dropping privileges, but nothing enforces it.
- Fix: document that `PF.close` must run before `fork` or a privilege drop, and optionally add `PF.fork_safe!`. This is mainly a documentation control.
- Control: doc only. `PF.close` doc comment (pf/device.cr) and pf/README.md now state that the descriptor is inherited by fork, must be closed before a fork/privilege drop, and that pf work must precede Capsicum.enter.
- Test: none
- Residual risk / behaviour change: a process that forks without calling PF.close leaks the fd to the child. No `fork_safe!` added.
#### PF-6 Unbounded growth loops driven by kernel-reported sizes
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
#### PF-7 Dummynet raw socket created without close-on-exec
- Severity: info
- Status: fixed
- Where: src/freebsd/dummynet/api.cr:440-447 (`LibC.socket(AF_INET, SOCK_RAW, IPPROTO_RAW)`)
- Class: fd leak across fork/exec
- Attacker / precondition: a multithreaded caller that forks and execs in another thread while a dummynet call is in flight.
- Impact: the child can inherit a root raw socket. The window is the duration of one setsockopt or getsockopt call. The runtime project uses `-D without_mt`, so this is unlikely.
- Evidence: the `socket` call uses no `SOCK_CLOEXEC` flag.
- Fix: use `SOCK_RAW | SOCK_CLOEXEC`.
- Control: the dummynet raw socket is created with `SOCK_RAW | SOCK_CLOEXEC` (dummynet/api.cr `with_socket`).
- Test: none (not observable without a multithreaded fork race)
- Residual risk / behaviour change: none.
#### PF-8 Dummynet reply parsing trusts kernel-supplied C strings
- Severity: info
- Status: fixed
- Where: src/freebsd/dummynet/api.cr:583 (`String.new(ep.name.to_unsafe)`), 639 (`String.new(sch.name.to_unsafe)`); unaligned header read at api.cr:476
- Class: memory safety
- Attacker / precondition: a malicious kernel module or a corrupted reply only. The socket is root-only. A caller without root cannot reach it.
- Impact: `sch.name` and `ep.name` are 16-byte fields in a local struct copy. If the kernel does not NUL-terminate them, `String.new` reads past the field into the adjacent stack struct. The unaligned `DnId*` read from a `Bytes` slice is harmless on x86 and arm64.
- Evidence: `read` (api.cr:482-486) zero-fills before copying, so a short reply is safe. A full-size unterminated name is not bounded.
- Fix: use `String.new(ptr, LibC.strnlen(ptr, 16))`. This is the same pattern as `PF.read_name`.
- Control: `Dummynet.cstring` (dummynet/api.cr) reads a name field bounded by the field size (`index(0) || N`); used for `ep.name` and `sch.name`. The unaligned header read was not changed (harmless on x86/arm64).
- Test: none (private; needs a hostile kernel reply)
- Residual risk / behaviour change: none.
#### PF-9 Non-reentrant libc lookups
- Severity: info
- Status: fixed
- Where: src/freebsd/pf/format.cr:7,25 (`getprotobynumber`, `getprotobyname`); pf/address.cr:530-531,575-577 (`getservbyname`, `getservbyport`)
- Class: memory safety (thread-safety)
- Attacker / precondition: multithreaded use. The project builds with `-D without_mt`, so currently none.
- Impact: these functions return pointers into static buffers. Concurrent calls from several fibers/threads can overwrite the result before it is copied. The `String.new(entry.value.p_name)` copy happens right after the call, so the window is small.
- Fix: use the `_r` variants, or hold a mutex around lookups.
- Control: `PF.netdb_lock` (a Mutex, pf/device.cr) serializes `getprotobynumber`, `getprotobyname` (format.cr) and `getservbyname`, `getservbyport` (address.cr); the result is copied inside the lock.
- Test: none (needs concurrent threads; the project builds with -D without_mt)
- Residual risk / behaviour change: other code in the process calling netdb functions directly can still race with ours.
#### PF-10 sysctl.set takes any name and an unterminated string
- Severity: info
- Status: partly-fixed
- Where: src/freebsd/sysctl/api.cr:122-130, 247-249
- Class: authorization
- Attacker / precondition: a root (or jail root) caller passing a name or value from untrusted input.
- Impact: any writable OID can be set (`security.*`, `net.*`, `kern.*`). The library adds no allowlist. The kernel enforces root, securelevel and jail visibility, and the README states this. String values are written with `value.to_slice` and no NUL terminator. I could not verify whether the kernel always NUL-terminates written strings. I did not check this against the kernel source.
- Fix: document that callers must allowlist OID names. Optionally append a NUL to string values.
- Control: `Sysctl.set` (sysctl/api.cr `encode`) now writes string values with a terminating NUL (as sysctl(8) does) and raises InvalidError for a string with an embedded NUL. No OID allowlist is added; sysctl/README.md says callers taking OID names from untrusted input must allowlist them.
- Test: spec/sysctl/sysctl_spec.cr "refuses a string with a NUL byte before writing (PF-10)" (the NUL-terminator write is covered by the existing root spec "writes and restores a string OID", which could not run here as non-root)
- Residual risk / behaviour change: any writable OID can still be set by a root caller. The NUL terminator is new on the wire for string OIDs: root specs for string OIDs were not run here and should be run in the VM.
### Not reviewed / limits
- Struct layouts in pf/lib_pf.cr (PfrAddr, PfiocTable, PfiocIface, PfiKif and the ioctl numbers) and dummynet/lib_dummynet.cr against /usr/include/net/pfvar.h and netinet/ip_dummynet.h were not compared field by field. Layout bugs would be a memory-safety issue.
- The remaining parts of pf/dsl.cr (about 700 lines of option setters), pf/rule.cr, pf/rule_netlink.cr, pf/ether.cr and pf/state.cr were only sampled with grep for conversions, string handling and external calls. The same applies to dummynet/types.cr, except the range checks.
- FreeBSD::Netlink (src/freebsd/netlink.cr) parsing of kernel replies is another reviewer's area. I only used it as called from pf.
- Kernel behaviour (how pf resolves `../` in anchors, how sysctl terminates strings) is from memory, not verified here. Nothing was executed, and the test VM was not used.


## File systems: zfs, be, mount, fstab, devfs, acl, ext_attr, file_flags

Scope: every .cr file in src/freebsd/{zfs,be,mount,fstab,devfs,acl,ext_attr,file_flags}/ plus the entry files (zfs.cr, be.cr, mount.cr, fstab.cr, devfs.cr, acl.cr, ext_attr.cr, file_flags.cr), and the READMEs for claims. None of these modules shell out (no Process.run/backticks found), none touch the network, and none create temp files themselves; the only file-writing path is `Fstab::Table#write`, which uses `FreeBSD::AtomicFile`.

### Controls already in place
- src/freebsd/be/api.cr:114-117 `BE.valid_name?`: ASCII alnum plus `-_.` only, rejects `.`/`..`, max 255 bytes
- src/freebsd/be/api.cr:276 `Handle#create` rejects an invalid name before libbe is called (prevents `/` nested datasets)
- src/freebsd/be/api.cr:387 `Handle#valid_name?` adds libbe's own `be_validate_name`
- src/freebsd/be/api.cr:247,318,405 output buffers are `MAXPATHLEN + 1` zeroed bytes, so the C strings read back are always terminated
- src/freebsd/be/api.cr:396 every libbe call goes through `live`, which raises on a closed handle (no use after `libbe_close`)
- src/freebsd/be/api.cr:156-158 `libbe_init` NULL result is turned into `NoPoolError`; `libbe_print_on_error(false)` stops libbe printing to stderr
- src/freebsd/mount/spec.cr:33 mount point must be absolute; spec.cr:34 type must not be empty
- src/freebsd/mount/api.cr:166-175 nmount strings are copied to fresh NUL-terminated `Bytes` and kept alive (api.cr:187) until after the call
- src/freebsd/mount/api.cr:179-184 `errmsg` buffer is a zeroed 256-byte `Bytes`, so reading it back is bounded
- src/freebsd/mount/api.cr:7-14 `getfsstat` is sized from a first call (+4 slack) and retried when the buffer comes back full; `Statfs` layout matches the 12+ struct (lib_mount.cr:18-43)
- src/freebsd/mount/mount_point.cr:130-133 `remount` only carries the `UPDATABLE` flag subset and passes `MNT_UPDATE`; nullfs refuses it in the kernel
- src/freebsd/mount/api.cr:196-199 `normalize` uses `File.realpath` before comparing mount points (symlinked paths still match the kernel's canonical `f_mntonname`)
- src/freebsd/fstab/entry.cr:157-160 and fstab/vis.cr:56-67 spec and file fields are vis(3) encoded on write (space, tab, newline, control bytes, backslash become `\NNN`)
- src/freebsd/fstab/entry.cr:185-189 `Entry.parse` rejects lines with fewer than 4 fields or no rw/ro/rq/sw/xx; fstab/table.cr:39-41 `strict:` raises `ParseError` instead of keeping the line
- src/freebsd/fstab/entry.cr:164-166 and table.cr:131-135 unchanged entries, comments and rejected lines are written back byte-for-byte (a rewrite cannot silently alter lines the caller did not touch)
- src/freebsd/fstab/vis.cr:14,46 decode is bounds-checked (`i + 1 >= bytes.size`, `j < bytes.size`) and masks octal to a byte
- src/freebsd/devfs/rule.cr:52-54,59-62 mode 0..0o7777, included ruleset 1..65535 and rule number 0..65535 are range checked
- src/freebsd/devfs/rule.cr:65-67 pattern must be 1..199 bytes, so the copy into the 200-byte `dr_pathptrn` (rule.cr:175) cannot overflow and stays NUL-terminated (struct is zero-initialised)
- src/freebsd/devfs/rule.cr:68-70 a rule needs an action; rule.cr:46 hide and unhide are mutually exclusive
- src/freebsd/devfs/rule.cr:92-100 user and group names are resolved through System::User/Group and raise when unknown
- src/freebsd/devfs/conf.cr:32,38-39 section header regex is anchored and only `add` lines are accepted; errors carry file:line
- src/freebsd/devfs/ruleset.cr:18 ruleset number 1..65535; ruleset.cr:281 the devfs mount is opened `O_RDONLY | O_CLOEXEC` and closed in `ensure`
- src/freebsd/devfs/ruleset.cr:87-94 `add(Enumerable)` is all-or-nothing (rolls back rules it added)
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
- src/freebsd/acl/list.cr:153 an ACL longer than 254 entries is refused before the fixed-size `acl_init` buffer is filled; acl/api.cr:140 `from_mode` masks to 0o777
- src/freebsd/acl/list.cr:152-173 the `acl_t` is freed in `ensure`; list.cr:199-203 `read_free` frees in `ensure`
- src/freebsd/acl/api.cr:3 and ext_attr/api.cr:30 targets can be an open `IO::FileDescriptor`, and `follow: false` variants (acl_*_link_np, extattr_*_link) exist for every call
- src/freebsd/acl/lib_acl.cr:6-27 struct layout checked against /usr/include/sys/acl.h (254 entries, `acl_cnt`, `acl_spare[4]`)
- src/freebsd/ext_attr/api.cr:143-154 `parse_list` bounds-checks each length byte against the buffer; api.cr:46-59,115-123 size query + read loops handle growth between calls (no silent truncation)
- src/freebsd/file_flags/api.cr:72,82 `lchflags` and `fchflags` variants exist; api.cr:102 octal form is anchored `\A[0-7]+\z`; api.cr:26-35 unknown keywords raise
- src/freebsd/file_flags/api.cr:136-150 securelevel refusal (EPERM for root) is reported as `SecurelevelError` instead of failing silently

### Findings

#### FS-1 Fstab#write inherits all AtomicFile weaknesses (symlink replaced, no fsync, non-exclusive temp, path chmod/chown)
- Severity: low
- Status: fixed
- Where: src/freebsd/fstab/table.cr:141-144 (calls src/freebsd/atomic_file.cr:20-39)
- Class: filesystem
- Attacker / precondition: anyone who can write to the directory of the target (default `/etc` is root only, so this needs a caller that passes another path) or a power loss/crash during the write. The default target `/etc/fstab` cannot be exploited by an unprivileged user.
- Impact: (a) if `/etc/fstab` is a symlink, `File.read` follows it but `File.rename(tmp, path)` replaces the symlink with a regular file, the real file is not updated; (b) no fsync of the temp file or the directory before/after rename, so a crash can leave a zero-length or partial `/etc/fstab` (system fails to mount filesystems at the next boot); (c) the temp file is created by `File.write` (no `O_EXCL`, no `O_NOFOLLOW`), and `chmod`/`chown` are applied by path afterwards; the name has only `pid` + 32 random bits, so a writer in the same directory has to guess it, but a hit follows a planted symlink; (d) `File.info?`/`File.read` (check) vs `rename` (use) is a TOCTOU, and an interleaved writer's change is lost; (e) `File.chown ... rescue nil` (atomic_file.cr:33) hides a failure to keep the owner, so the new file can silently end up owned by the caller instead of the original owner.
- Evidence: atomic_file.cr:21-22 (stat + read by path), :29 temp name, :31 `File.write(tmp, ...)` with default flags, :32-33 path-based chmod/chown, :34 rename, no `fsync` anywhere in the file. fstab/table.cr:143 passes `target` straight through.
- Fix: in `AtomicFile`: `open(tmp, O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC, 0o600)`, `fchmod`/`fchown` on the fd, `fsync` the fd, `rename`, `fsync` the directory fd; resolve a symlink target first (`File.realpath` or `readlink`) so the link survives; do not swallow chown errors when the original owner differs from the process uid. Fstab itself needs no change once AtomicFile is fixed.
- Control: `Fstab::Table#write` goes through `AtomicFile.write_if_changed` (rebuilt on SafeFS: O_EXCL|O_NOFOLLOW temp, fchmod/fchown on the fd, fsync of file and directory, rename). A symlink at the target now raises `SafeFS::SymlinkError`; `write(..., follow_symlinks: true)` resolves a trusted link once and writes the target (src/freebsd/fstab/table.cr:137-146). The text is validated before anything is written (FS-2).
- Test: spec/fstab/fstab_spec.cr "FreeBSD::Fstab hardening": "does not replace a symlinked fstab unless asked", "does not write anything when an entry is invalid".
- Residual risk / behaviour change: writing a symlinked /etc/fstab now raises unless `follow_symlinks: true`. Two concurrent writers still last-writer-wins (documented in AtomicFile).
#### FS-2 Fstab entries: vfstype, options and `#` are written unescaped (line/field injection)
- Severity: low
- Status: fixed
- Where: src/freebsd/fstab/entry.cr:157-160 (`to_s`), :44,56,111-119 (options), vis.cr:57,60 (encode set)
- Class: parsing untrusted input / injection into generated config
- Attacker / precondition: a caller that builds `Entry` values from untrusted strings (for example a jail or VM name, a user-supplied mount option) and writes the table as root.
- Impact: `to_s` only vis-encodes `spec` and `file`. `vfstype` is written as is, and each option as is joined with `,`. A value containing a newline, tab or space injects a new fstab line or shifts fields, for example `Entry.new("/dev/ada0p2", "/data", "ufs", ["rw", "\n/dev/ada1 / ufs rw 1 1"])` writes a second line that replaces the mount of `/`. Also `Vis.encode` does not escape a leading `#`: a spec or file starting with `#` turns the written line into a comment (the entry disappears, for example a protection like `nosuid` line is lost); `parse` stops at a field that starts with `#` (entry.cr:182) so even a `#` after a tab ends the line.
- Evidence: entry.cr:158-159 `io << Vis.encode(spec) << '\t' << Vis.encode(file) << '\t' << vfstype << '\t'; io << mntops`; `set_option`/`options` have no validation; `Entry.new` raises nothing for blanks.
- Fix: in `Entry#initialize` and the option setters raise `ArgumentError` when `vfstype` or any option matches `/[\s#]/` (options also must not contain `,`), and have `Vis.encode` also escape a leading `#`. Same check on `freq`/`passno` is not needed (Int32).
- Control: `Entry#validate!` (called by `Entry#to_s`, so by every write of a changed or added entry) raises `ArgumentError` for an empty spec/file, an empty/blank/`#`/`,`/control/NUL `vfstype`, no options, or an option that is empty, contains blank, `#`, `,`, a control byte or NUL; `set_option` checks too (src/freebsd/fstab/entry.cr:155-195). `Vis.encode` also escapes a leading `#` as `\043` so a spec/file cannot turn the line into a comment (src/freebsd/fstab/vis.cr:53-65). Unchanged parsed lines keep their original text.
- Test: spec/fstab/fstab_spec.cr "refuses options and vfstype that would inject a line or field", "encodes a leading # so the line is not a comment".
- Residual risk / behaviour change: `Entry#to_s`/`Table#write` can now raise `ArgumentError` for entries that used to be written (and were broken). Entries mutated through the public `options` array are caught at write time, not at mutation.
#### FS-3 ZFS.receive mounts what an untrusted send stream says (default `mount: true`), with stream properties applied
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
#### FS-4 Pool.import (and importable) trust pool metadata from disks and mount by default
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
#### FS-5 Pool.create skips the in-use / mounted-device checks that zpool(8) performs
- Severity: low
- Status: partly-fixed
- Where: src/freebsd/zfs/pool_spec.cr:168-173 (`leaf`), src/freebsd/zfs/pool.cr (pool_spec.cr:246-264 `create`)
- Class: authorization / fail-open destructive operation
- Attacker / precondition: a privileged caller that passes a wrong or attacker-influenced device name (for example from a config file or a web form).
- Impact: `zpool_create` overwrites the labels and data of any device named, including one that holds a mounted UFS, an exported pool, or a swap device. The checks of zpool(8) (`check_in_use`, `check_device`, `-f` handling in zpool's vdev code) live in the zpool command, not in libzfs, and are not reproduced here (not verified against source in this environment; taken from libzfs/zpool structure). The kernel only refuses a device that is currently open as an active vdev.
- Evidence: `leaf` only decides `file` vs `disk` with `File.file?` (TOCTOU, then used as `type`) and prefixes `/dev/` for relative names; there is no `force:` parameter, no in-use probe, no `zpool_in_use`. A relative name like `../etc/x` becomes `/dev/../etc/x`.
- Fix: before `zpool_create`, call `zpool_in_use` (libzfs) for each leaf and refuse with a `BusyError` unless a `force: true` option is given; reject device names containing `..`.
- Control: `Pool.create(..., force: false)` first calls libzfs `zpool_in_use` on every leaf device (data, log, cache, spare) and raises `BusyError` when another pool's label is found (active, exported, spare, cache), unless `force: true` (`refuse_devices_in_use`, src/freebsd/zfs/pool_spec.cr). `PoolSpec` refuses device names with `..` components, NUL, or empty (`InvalidError`); `PoolSpec#device_paths` lists the leaves.
- Test: spec/zfs/hardening_spec.cr "pool create" (the `..`/NUL refusal and path listing). The in-use probe itself needs a root run with a labelled device.
- Residual risk / behaviour change: a device that holds a mounted UFS, swap or other non-ZFS data is not detected (zpool_in_use only reads ZFS labels). `create` can newly raise `BusyError` for devices with an exported pool label; use `force: true`.
#### FS-6 Devfs rulesets are replaced non-atomically and rollback failure is swallowed (fail-open window)
- Severity: low
- Status: partly-fixed
- Where: src/freebsd/devfs/ruleset.cr:116-127 (`replace`), :238-244 (`Devfs.define`), conf.cr:61-65 (`load_conf`)
- Class: authorization (fails open) / sandboxing
- Attacker / precondition: a privileged caller that reloads rules while jails or mounts use the ruleset; the second `add` fails (bad rule, race with another writer) or the process dies between `clear` and `add`.
- Impact: `replace` first deletes every rule (`clear`, :119-120), then adds the new ones. Between those two steps, and permanently if `add` raises and the restore `add(old) rescue nil` (:124) also fails, the kernel has an empty ruleset (and forgets it, per the doc at :110-111). Mounts that applied the ruleset when new nodes appear then no longer have the `hide` rules (jail `/dev` exposing `/dev/mem`, disks), which is the opposite of what a hardening ruleset is for. I did not verify the kernel's exact behaviour for a mount whose ruleset number has been forgotten.
- Evidence: ruleset.cr:119-126; the error from the failed restore is discarded.
- Fix: add the new rules under a temporary free ruleset number (`free_number`), apply/use it, then swap; or at least surface the restore failure (raise it together with the original) and document that `replace` is not atomic. `rules.each ... add` could also be preceded by a dry validation of all rules.
- Control: `Devfs::Ruleset#replace` converts every new rule to its kernel form before deleting anything (a bad rule raises before the old rules are touched), and when adding fails and the restore also fails it raises the new `Devfs::RestoreError` (carries both messages, `cause` and `restore_error`) instead of swallowing the second failure. The doc and README now state it is not atomic (src/freebsd/devfs/ruleset.cr:116-150, errors.cr). `Devfs.with_mount` opens with `O_NOFOLLOW` and refuses NUL.
- Test: spec/devfs/devfs_spec.cr "rejects rules the kernel would not take" (NUL pattern). The replace/restore path needs root and a devfs: no spec added (the existing root spec "replaces rules all or nothing" still covers the normal path).
- Residual risk / behaviour change: the empty window between clear and add remains (the kernel has no swap call); callers should define rulesets before the jails using them start. `replace` can now raise `RestoreError` (a subclass of `Devfs::Error`).
#### FS-7 Path-based operations follow symlinks by default and use check-then-use (ACL, ExtAttr, FileFlags, Mount, Devfs)
- Severity: low
- Status: partly-fixed
- Where: src/freebsd/acl/api.cr:42,67,88,95 (`follow: true`, `delete` = `get` + `set`); src/freebsd/ext_attr/api.cr:35,83,95,112 (`follow: true`); src/freebsd/file_flags/api.cr:42,69,112-121 (`change` = stat, compute, chflags by path); src/freebsd/mount/api.cr:123,132-135,146 (`unmount(spec.path)` after `mount`, `find` after nmount); src/freebsd/devfs/ruleset.cr:131-146,279-283 (`open(path)`)
- Class: filesystem (symlink following, TOCTOU)
- Attacker / precondition: an unprivileged user who controls a directory component or the final path element and a privileged caller that operates by path in it (cleanup tool, jail provisioning, backup restore).
- Impact: a path swapped for a symlink between the check and the call makes `chflags`, `setfacl`, `extattr_set` or `unmount` hit a different object (for example setting `uchg`/`schg` on, clearing the ACL of, or setting a `system` attribute on, a file the attacker pointed to). `FileFlags.change` also reads flags from one file and writes the result to whatever is at the path at write time. `Mount.with` unmounts by path in `ensure` (mount/api.cr:123), so if the path now resolves to something else mounted, that is unmounted (with `force` after 2 s).
- Evidence: all calls use `path.to_s` with the non-`_link`/non-`_fd` syscalls by default; no `O_NOFOLLOW` open + `f*` call pattern in any of these modules. The API does accept `IO::FileDescriptor` and `follow: false`, so the safe form exists but is not the default and not recommended in the READMEs.
- Fix: document the fd form (`File.open(path, ...)` with `O_NOFOLLOW` then `ACL.get(fd)`, `ExtAttr.*(fd)`, `FileFlags.get/set(io)`) as the way to operate on untrusted trees; change `FileFlags.change` to open once and use `fstat`/`fchflags`; for `Mount.with` unmount by the `fsid` returned by `mount` (compare `Mount.find(path).fsid`) before unmounting.
- Control: `ACL.delete(path, follow: true)` and `FileFlags.change(path, ...)` (so `add`, `remove`, `modify` by flag list) open the path once (`FileFlags` with O_NONBLOCK so a FIFO does not block; falls back to the path only on EACCES) and read/modify/write through the descriptor, closing the check-then-use gap. `Mount.with` records the mounted `fsid` and refuses to unmount a path that now holds a different file system (`Mount::Error`). `Devfs.with_mount` uses `O_NOFOLLOW`. (src/freebsd/acl/api.cr, file_flags/api.cr, mount/api.cr)
- Test: spec/file_flags/hardening_spec.cr "changes flags through one descriptor and still works for a normal file", "does not block on a FIFO"; ACL/Mount fsid logic has no unprivileged spec (needs a mount: root only).
- Residual risk / behaviour change: path-based `get`/`set`/`ExtAttr`/`ACL.get/set` with `follow: true` still resolve the path per call: for untrusted trees use the fd form (`File.open` then pass the IO) as documented; `follow: false` variants stay path-based (a symlink cannot be opened). `FileFlags.change` on a path that cannot be opened (EACCES) falls back to the path form.
#### FS-8 Embedded NUL bytes silently truncate strings passed to C
- Severity: low
- Status: fixed
- Where: src/freebsd/mount/api.cr:168-171 (nmount values), mount/api.cr:135,37 (`unmount`/`statfs` path); zfs/library.cr:77-96 (`nvlist_add_string`, string arrays), zfs/api.cr:5-8,124-125,146,188 (names), zfs/dataset.cr:221,294 and properties; devfs/rule.cr:173-176; ext_attr/api.cr:167-193 (attribute names); acl/api.cr:128 (`acl_from_text`); be/api.cr:238-319 (all BE names except `create`)
- Class: memory safety / parsing (C string handling)
- Attacker / precondition: untrusted text reaches one of these parameters (a mount path or option, a dataset or property value, an attribute name).
- Impact: Crystal passes `String#to_unsafe` to `LibC::Char*` without a NUL check, so `"/jails/a\0/../../etc"` is seen by the kernel as `/jails/a`; a check done in Crystal on the full string (prefix, allow-list, `valid_name?`) is then not what the C side operates on. Only `ZFS.valid_name?` (types.cr:209) rejects NUL; `ZFS.create/open/snapshot`, `BE.*` (except via `valid_name?` in `create`), `Mount::Spec` and ExtAttr do not.
- Evidence: mount/api.cr:168-171 copies `text.bytesize + 1` bytes including any inner NUL; spec.cr:33 only checks `starts_with?('/')`; no `includes?('\0')` check in these modules other than types.cr:209. (Crystal's own `File` APIs do check; these direct `fun` calls do not.)
- Fix: one helper (for example `FreeBSD.cstr!(string)`) that raises `ArgumentError` on `'\0'`, used in `Mount::Spec` (path, from, option names and values), the ZFS/BE entry points, `ExtAttr` names and `Devfs::Rule` patterns.
- Control: NUL bytes raise `ArgumentError` before reaching C in: Mount::Spec (type, path, from, option names/values), `Mount.unmount/of/nmount` (src/freebsd/mount), ZFS (`check_no_nul!` in dataset/pool/snapshot names, rename/clone targets, hold tags, property names/values, `NvList#[]=` keys and string values, `ZFS.cstr`), BE (`check_name!` charset check, mount `at:`, log message), Devfs::Rule patterns and mount paths, ExtAttr path and attribute name (all four `call_*`), ACL paths and ACL text, FileFlags paths.
- Test: spec/mount/hardening_spec.cr "refuses NUL bytes ...", spec/zfs/hardening_spec.cr (several), spec/ext_attr/hardening_spec.cr, spec/acl/hardening_spec.cr, spec/file_flags/hardening_spec.cr, spec/devfs/devfs_spec.cr, spec/be/be_spec.cr.
- Residual risk / behaviour change: For the listed modules. each module has its own small helper (the shared one in SafeFS rejects empty strings, which is wrong for property values). Paths reaching libzfs only through `Dataset` objects already opened by name are checked at open.
#### FS-9 BE: only `create` validates names; `snapshot_path` and `import` accept arbitrary datasets/streams
- Severity: low
- Status: fixed
- Where: src/freebsd/be/api.cr:246-250,301,316-326,353-354,361-367 (no `BE.valid_name?`), :411-413 (`snapshot_path`), :270-292 (`from:`), :375-377 (`import`)
- Class: filesystem / parsing untrusted input
- Attacker / precondition: a root caller that passes untrusted BE names, or an untrusted `export` stream to `import`.
- Impact: `activate`, `destroy`, `mount`, `rename`, `snapshot`, `deactivate` pass the caller's string to libbe unchecked (libbe validates some of them itself; not all verified here), so names with `/` or `@` can address datasets below the root. `snapshot_path` uses any argument that contains `/` as a full dataset path (api.cr:412), so `create(snapshot: "other/pool/ds@x")` clones a dataset outside the BE root. `be_import` receives an arbitrary stream (zfs recv semantics, see FS-3) and I could not verify whether libbe masks `mountpoint`/`canmount` of the received data. `with_mounted` always unmounts with `force: true` in `ensure` (api.cr:335), which can break processes that still use the mounted BE (for example a jail the caller started), and an exception from `unmount` replaces the block's exception.
- Evidence: see lines above.
- Fix: call `BE.valid_name?` (and for snapshots a `name@snap` check) in every public method that takes a BE name; reject `/` in `snapshot:` unless a `root:` is opted in; document that `import` must only get trusted streams; do not use `force` unless the block failed to release the mount.
- Control: `BE.check_name!` (the existing `valid_name?` charset) is called in activate, deactivate, mount, unmount, rename (both), destroy, export, import, snapshots, snapshot, create `from:`; `exists?` returns false for an invalid name. `BE.check_snapshot_ref!` limits `create(snapshot:)`/`from: "x@y"` to `name@snap` (both parts checked) or a full path directly below the BE root (`<root>/name@snap`); other datasets and `..` are refused with `InvalidNameError`. `with_mounted` now does a normal unmount and raises on failure; it forces only when the block raised (and then ignores the unmount failure so the block's exception is kept); `force_unmount: true` restores the old behaviour (src/freebsd/be/api.cr).
- Test: spec/be/be_spec.cr "refuses names and snapshot references that leave the BE root".
- Residual risk / behaviour change: Import caveat accepted. `with_mounted` no longer force-unmounts after a successful block (a busy mount now raises). `import` still applies a stream like `zfs receive`; it is documented to be for own streams only; libbe's mountpoint handling was not verified. `snapshot:` with a path outside the BE root now raises (was silently accepted).
#### FS-10 Mount::Spec accepts no nosuid/noexec defaults and relative `from`
- Severity: info
- Status: fixed
- Where: src/freebsd/mount/spec.cr:29-35, :171-178; mount/api.cr:58-67,161-186
- Class: privilege and sandboxing
- Attacker / precondition: a root caller mounting content or device that an attacker controls (disk image, user directory via nullfs).
- Impact: a `Spec` mounts with whatever flags the caller adds; nothing sets `nosuid`/`noexec`/`nosymfollow` by default, so a nullfs mount of a user-writable directory into a jail root (README example `nullfs("/data", "/jails/web/data")`) exposes setuid binaries unless the caller remembers `nosuid`. `from` is not required to be absolute, so a relative nullfs target is resolved against the process cwd by the kernel. `option(name, ...)` can override the built-in `fstype`/`fspath` pairs because user options are appended (spec.cr:177) and the kernel takes the first match of a name only for some lookups.
- Evidence: spec.cr:33 validates only `path`; no validation of `from`, `type` charset or option names.
- Fix: require absolute `from` for nullfs/unionfs, reserve the names `fstype`, `fspath`, `from`, `errmsg`, and add a `Spec#untrusted` convenience (nosuid, noexec, nosymfollow) or a `safe: true` keyword.
- Control: `Mount::Spec#option` refuses the names `fstype`, `fspath`, `from`, `target`, `errmsg` and empty names; nullfs/unionfs require an absolute `from`; new `Spec#untrusted` sets nosuid, noexec, nosymfollow (src/freebsd/mount/spec.cr). No default flags were changed (opt-in).
- Test: spec/mount/hardening_spec.cr "does not let an option override the built-in nmount names", "requires an absolute source for nullfs and unionfs", "has an untrusted preset ...".
- Residual risk / behaviour change: a nullfs/unionfs `Spec` with a relative source now raises `ArgumentError`. nosuid/noexec are still not on by default.
#### FS-11 Pool::features walks a global table one entry past its end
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
#### FS-12 Kernel/library-supplied counts and nested nvlists are trusted without limits
- Severity: info
- Status: fixed
- Where: src/freebsd/acl/list.cr:182-194 (`cnt` used as loop bound over a 254-entry array); src/freebsd/zfs/library.cr:141 (`String.new(str)` on a possibly NULL string), :189-249 (recursive `NvList.value`, arrays sized by `count`), pool.cr:441 (recursive `Vdev.from`)
- Class: memory safety / resource exhaustion
- Attacker / precondition: only a malicious or buggy libc/libzfs/kernel; in practice pool configs read from a crafted disk are parsed by libzfs first.
- Impact: `Native.read` indexes `natives[index]` for `acl.value.cnt` entries without capping at `ACL_MAX_ENTRIES` (OOB read if `cnt > 254`); `NvList#each` passes a possibly NULL `nvpair_value_string` result to `String.new` (crash); events and channel-program results are converted recursively without a depth limit (deep nesting only from the kernel, bounded by the kernel's nvlist size limits).
- Evidence: lines above; none of these paths clamp.
- Fix: `cnt = {acl.value.cnt, ACL_MAX_ENTRIES}.min`; check `str.null?` in `NvList#each`; pass a depth counter to `NvList.value`.
- Control: ACL `Native.read` caps the entry count at 254 (`ACL_MAX_ENTRIES`); `NvList#each`, `NvList.value` and string arrays treat a NULL string as nil; `NvList#to_h` takes a depth and raises `ZFS::Error` below 32 levels (`MAX_DEPTH`) (src/freebsd/acl/list.cr, zfs/library.cr).
- Test: spec/acl/hardening_spec.cr "never reads more entries than the struct holds" (forged count 100000). No spec for the depth limit (needs a crafted nvlist).
- Residual risk / behaviour change: a pool event or channel-program result nested more than 32 levels now raises.
#### FS-13 libzfs/libbe handles are released by GC finalizers without the lock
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
### Not reviewed / limits
- Nothing was executed against ZFS, devfs or nmount (no pool, no root, no test VM was used; read-only review). FS-3, FS-4, FS-5 and FS-6 rest on the code plus libzfs/devfs semantics as I know them, not on a reproduction. One experiment was run: a tiny C program showed `acl_calc_mask` keeps the same `acl_t` pointer (no double free in `List#with_calculated_mask`, acl/list.cr:134-144), so that was dropped.
- libzfs, libbe, libzutil, libc ACL/extattr code and the kernel (nmount, devfs, chflags) were treated as black boxes; the quality of their validation of names, streams, and pool configs was not audited.
- src/freebsd/atomic_file.cr was read only to the extent fstab uses it (see FS-1); the main AtomicFile review belongs to another area.
- Not reviewed in depth: acl/types.cr, file_flags/flag.cr, the per-module errors.cr files (enum and error-mapping only), zfs/pool_spec.cr's nvroot details beyond the points above, and the `.cr` spec files (not shipped code). README text was compared with the code only for security-relevant claims (atomic write, root requirements); the claim "atomic write" for Fstab (fstab/README.md:65-67) holds for readers (rename) but not for crash safety (FS-1).


## Containers and VMs: jail, bhyve, oci, rctl, cpuset, mac

Scope: every .cr file under src/freebsd/{jail,bhyve,oci,rctl,cpuset,mac}/ plus the top-level jail.cr, bhyve.cr, oci.cr, rctl.cr, cpuset.cr, mac.cr, and the READMEs. Paths below are relative to src/freebsd/. Nothing was executed against the system. One read-only check was made: a disassembly of /usr/lib/libvmmapi.so.7 (see JAIL-5).

### Controls already in place
- oci/config.cr:284-291 `validate!`: only oci 1.x is accepted, `process.args` must not be empty, `process.cwd` and mount destinations must be absolute.
- oci/config.cr:261-265 type errors in config.json become `ParseError`. The stdlib JSON pull parser caps nesting at 512 (`max_nesting`, pull_parser.cr:94 of the installed Crystal 1.22.2).
- oci/converter.cr:68,153-158 `ALLOW_NAME` regex restricts `allow.*` permission names (jail param injection).
- oci/converter.cr:127-132 jail sys values (`new`/`inherit`/`disable`) are checked against an allowlist.
- oci/converter.cr:324-336 `clean_path` normalises mount destinations lexically and refuses `..` above the root.
- oci/converter.cr:316-318,305 tmpfs size and mode are validated by regex or octal parse.
- oci/converter.cr:400 `cpu.period == 0` is rejected. Line 430 requires `NAME=value` env entries.
- oci/converter.cr:86,422-426,449 ignored security-relevant settings (readonly root, capabilities, rlimits, noNewPrivileges, hooks) produce warnings. Hooks are never executed, so config.json cannot cause command execution on the host.
- oci/runtime.cr:32,174-178 container id `ID_PATTERN` (no `/`, `.`, leading `-`, and not purely numeric) is checked on every state, lock and path helper (180-191). This blocks path traversal in `<root>/<id>`.
- oci/runtime.cr:52,55,195-196 state root and state dir are created 0700 and the lock file 0600. Operations on one id are serialised with flock.
- oci/runtime.cr:212 state.json is written through `AtomicFile.write_if_changed` with mode 0600.
- oci/runtime.cr:246-268 mount points under the rootfs are created component by component with `lstat`. Symlinks and wrong types are refused (but see JAIL-2).
- oci/runtime.cr:272-273 the container process starts with `clear_env: true`, so the host environment does not leak.
- oci/runtime.cr:287-293 the privilege drop order is umask, `setgroups`, `setgid`, `setuid` last. Each call raises on failure, and the child exits 127 if it fails. The command is resolved after `jail_attach` (inside the jail).
- oci/runtime.cr:311-322 `teardown` attempts every step, keeps the state on failure and raises the first error.
- jail/process.cr:88 the error pipe is close-on-exec. Line 90 `pdfork(cloexec: true)`. Line 103 the dup2-onto-self case clears CLOEXEC only for the intended stdio fd.
- jail/process.cr:95,218,271 `jail_attach_jd` (the descriptor) is used when the handle has one, so a reused jid cannot redirect it. Spawn failures are reported through the pipe and the child never continues unjailed (`report_failure` calls `_exit(127)`).
- jail/process.cr:196-198 the default stdio for `spawn` and `run` is `/dev/null` (`Close`), not inheritance.
- jail/descriptor.cr:20 jail descriptors are set CLOEXEC. jail/watch.cr:52 uses `kqueue1(O_CLOEXEC)`.
- jail/param_list.cr:88-91 parameter names are resolved by libjail against the kernel's `security.jail.param.*` tree. An unknown name raises. Values are typed by libjail (`jailparam_import`) and passed as jail_set iovecs, never as a command line or text config.
- jail/param_list.cr:161-163 the entry index is bounds-checked. Line 156-158 frees libjail allocations in `ensure`.
- jail/spec.cr:84-102,445-455 `create` and `mount_all` roll back mounts, devfs ruleset and rctl rules when a step fails.
- jail/spec.cr:272 `mac_do` rules are parsed and re-serialised (MAC::Do) before use.
- jail/throttle.cr:276-278 `throttle` refuses to shape a jail that shares the host's IP stack and has no addresses of its own. Line 239 `check_pf` refuses when pf is not ready.
- rctl/subject.cr:38-41 subject ids reject `:`, `,`, `/`, `=` and whitespace (rule text injection). Process and user ids must be numeric.
- rctl/resource.cr:100-102,153-156 the action name is checked against an allowlist. Amounts are non-negative, checked for overflow, and parsed by regex.
- rctl/api.cr:139-141 the output buffer grows only up to `kern.racct.rctl.maxbufsize`.
- rctl/conf.cr:23-29 `parse_conf` takes the first word of each line and reports the line number. `load_conf` is all-or-nothing (api.cr:64-74 rolls back on failure).
- cpuset/cpu_list.cr:20,66 CPU numbers are restricted to 0..1023 and the mask is bounds-checked. cpuset/api.cr:83 refuses an empty list (a CPU set that leaves nothing to run on).
- cpuset/api.cr:67,109 fixed-size masks (1024 CPUs, 256 domains) are passed with a matching byte size.
- bhyve/guest.cr:77,116 bhyve and bhyveload are started with an argv array (no shell) and by absolute path (bhyve/spec.cr:6,9).
- bhyve/spec.cr:36-37,68,96,183,252,319 and vm.cr:99 the VM name (no `/`, NUL, `.`, `..`, at most 229 bytes), memory size, NUMA policy, UUID, keyboard layout and config variable name are validated. Spec.cr:456-461 identity strings (serial, model, revision) must be printable ASCII without `,`. Line 493 checks the MAC address. Line 511 checks the MTU.
- bhyve/spec.cr:653 configuration goes to bhyve as `-o key=value` arguments, so values containing `,` cannot inject extra `-s` device options.
- bhyve/vm.cr:394-401 guest memory access is limited to ranges inside system-memory mappings. Line 413 the loop is bounded by the requested size. Checked arithmetic (`+` overflow raises).
- mac/do.cr:152-166 and mac/portacl.cr:89-105 rule input is parsed into typed rules and re-serialised with `to_s`, so a crafted string cannot smuggle extra rules into the sysctl. The mac_do uid/gid range is checked (do.cr:197) and PortACL ports/ids are range-checked (portacl.cr:45,75,180).
- mac/bsdextended.cr:83-90 rule text is parsed by libugidfw with a 1024-byte error buffer. Rules are re-read from the kernel through the same library.

### Findings

#### JAIL-1 OCI config.json can grant itself any host privilege (no policy layer)
- Severity: medium (high if the runtime is fed bundles whose config.json is not produced by a trusted engine)
- Status: fixed
- Where: oci/converter.cr:236-240 (bind source), 246-248 with jail/spec.cr:333-336 (`ruleset=0` is unfiltered devfs), 344-351 (devfs include and arbitrary `Devfs::Rule.parse` text, `freebsd.devices`), 107-125,175-193 (`allow.*`, `enforce_statfs`, `vnet`, `jid`, `sysv*`), 166-167,238-241 and oci/runtime.cr:237-241 (parent jail), 208-216 (host interfaces are moved into the container's vnet), 80 (`root.path` may be any directory, including `/`), 86 (read-only root is ignored).
- Class: privilege and sandboxing / parsing untrusted input
- Attacker / precondition: whoever writes the bundle's config.json, when the privileged caller of `Runtime#create` or `OCI.convert` treats it as untrusted.
- Impact: a container can (a) bind-mount any host path read-write, with suid and exec enabled by default (apply_options only adds `nosuid`/`noexec` if the config says so); (b) unhide every device node (`mounts: [{type: devfs, options: [ruleset=0]}]`, or `freebsd.devfs.rules: ["path * unhide"]`), including kmem and disks, which is a trivial jail escape; (c) enable `allow.mount*`, `allow.raw_sockets`, `allow.chflags`, `enforce_statfs=0`; (d) take host interfaces by name into its vnet; (e) use `root.path: "/"` so that mount points are created on the host's real `/`.
- Evidence: converter.cr lines above. None of them is checked against a caller-supplied policy, allowlist or deny list. `ruleset=0` is parsed at 246 and passed to `mount_devfs`, which turns 0 into no ruleset option (spec.cr:335, "ruleset: 0 mounts it unfiltered").
- Fix: add a `Policy` argument to `OCI.convert` / `Runtime.new` (allowed bind-source prefixes, allowed devfs rulesets and unhide patterns, allowed `allow.*`, allowed interfaces, required root prefix) and default to a restrictive one. Default bind mounts to `nosuid`, and refuse ruleset 0 unless the policy allows it. Until then, document that config.json must be trusted engine output.
- Control: New `OCI::Policy` (src/freebsd/oci/policy.cr) and `PolicyError < InvalidConfigError`. `OCI.convert(config, id, bundle, policy = Policy.default)` and `Runtime.new(root, policy = Policy.default)` check every host-reaching setting in converter.cr: `root.path` and bind sources must be below the bundle (realpath, symlinks resolved, `/` refused) or below `root_prefixes`/`bind_sources`; bind mounts are forced `nosuid` (`bind_nosuid`); `allow.*` only from `allow_permissions`; devfs ruleset only from `devfs_rulesets` (default [4]), ruleset 0 only with `unfiltered_devfs: true`, non-numeric `ruleset=` is an error; own devfs rules need `devfs_rules: true`; `freebsd.devices` must match `devices` globs; vnet interfaces must be in `interfaces`; parent jail, fixed jid, `sysv*=inherit` need explicit flags; `enforce_statfs` below `min_enforce_statfs` (2) refused. `Policy.trusted` grants everything and is the explicit opt-in. `Runtime#start` converts again under the same policy.
- Test: spec/oci/policy_spec.cr "FreeBSD::OCI::Policy (JAIL-1)" (accepts a plain container; refuses host privileges by default, 15 attack configs; refuses / and outside roots; resolves symlinks before checking; nosuid default; grants what the policy names; trusted; absolute prefixes).
- Residual risk / behaviour change: BREAKING for callers that feed bundles with bind mounts outside the bundle, `allow.*`, custom devfs rules or devices, host interfaces: they now get PolicyError and must pass a Policy (or `Policy.trusted`). Bind sources are checked at conversion; a symlink swapped in afterwards is not caught (nmount resolves by name). The kernel-side privileges of the allowed values are unchanged. The policy does not cover `freebsd.jail` fields not listed (ip addresses, host.hostname).
#### JAIL-2 Mount point symlink check can be bypassed (nested mounts, race); README claim is too strong
- Severity: medium
- Status: partly-fixed
- Where: oci/runtime.cr:246-268 (`prepare_mountpoints`, `prepare_component`), 53-65 (a gap between preparing and mounting), jail/spec.cr:84-92 and 445-455 (the actual `nmount`); README claim at oci/README.md:85-86.
- Class: filesystem (symlink following, TOCTOU)
- Attacker / precondition: someone who can write into a bind-mounted volume or the rootfs between `create` steps, e.g. a previous container with a shared volume, or a local user with write access to a bind source.
- Impact: nmount(2) resolves `fspath` following symlinks and runs as host root, so a mount that was meant to land inside the container root can land on any host directory (for example tmpfs or nullfs over `/etc`).
- Evidence: (1) `prepare_component` checks the underlying rootfs only, before any mount. With mounts `[nullfs /vol -> /data, tmpfs -> /data/sub]` the check for `/data/sub` is made on the rootfs underlay. After `/data` is mounted, `root/data/sub` resolves into `/vol/sub`. If `/vol/sub` is an absolute symlink to `/etc` (planted by an earlier container), the tmpfs is mounted on host `/etc`. (2) Even without nesting, checking (lstat at 260) and using (nmount in `spec.create`, after `resolve_parent`, `define_devfs_rules` etc.) are separate steps, so a directory can be swapped for a symlink in between. I read this; I did not reproduce it. (3) `root` itself is followed (`Dir.exists?` at 247, `File.expand_path` does not resolve).
- Fix: open the root with `O_DIRECTORY|O_NOFOLLOW` and resolve each destination through `openat(..., O_NOFOLLOW)` at mount time (or `realpath` the destination immediately before `nmount` and verify it is below the realpath of root). For mounts below another mount, check against the mounted tree, not the underlay. Mount in sorted order and verify after each mount that `statfs` of the target matches the intended mount. Reword README:85.
- Control: Mount points are created in `Runtime.prepare_mountpoints` (runtime.cr) with `SafeFS.walk(create: true)`/`openat` from a descriptor of the root opened `O_DIRECTORY|O_NOFOLLOW` (a symlink root is refused); no symlink on the way is followed, the leaf is created `O_EXCL|O_NOFOLLOW`. New `Jail::Spec#before_mount` runs a guard right before each nmount: it walks the destination again in the live tree (earlier mounts included, so a nested destination is checked inside the mounted volume, not the underlay) and creates what is missing; a directory swapped for a symlink raises InvalidConfigError and `Spec#create` unmounts what it mounted. README claim reworded (oci/README.md) to say what is and is not guaranteed.
- Test: spec/oci/policy_spec.cr "FreeBSD::OCI::Runtime mount points (JAIL-2)" (creates real dirs; file bind mount; symlink on the way and as leaf; below a file; symlink root; swapped-directory caught by the guard). The nested-mount case and the real nmount need root/mounts and were not run here.
- Residual risk / behaviour change: the final `nmount(2)` still resolves its path by name, so there is a small window between the guard and the mount (not atomic). Needs an attacker who can write into the rootfs or a shared volume concurrently. A nested destination below a read-only volume that lacks the directory now fails at mount time (guard cannot create it).
#### JAIL-3 OCI create rollback (and id reuse) destroys a foreign jail, its mounts and its rctl rules
- Severity: medium (low if ids are always engine-generated)
- Status: fixed
- Where: oci/runtime.cr:54-75 (create and its rescue), 311-322 (`teardown`), 63-64 (`state.mounts`, `state.rctl` set before the jail exists)
- Class: authorization (acts on objects it did not create) / privilege
- Attacker / precondition: whoever picks the container id, when a jail with that name already exists that this runtime did not create. The only collision check is `Dir.exists?(state_dir(id))` (line 54).
- Impact: `spec.create` fails (JAIL_CREATE on an existing name), then the rescue block calls `teardown(state)`, which does `Jail.find(state.jail).try &.remove` (kills the other jail and all its processes), unmounts `state.mounts` that are currently mounted (paths of the new root, which may be the other jail's) and `Rctl.remove(Rctl.jail(state.jail))` (every rctl rule for that name, including those of the pre-existing jail). The error shown to the caller is only "already exists".
- Evidence: `state.jail = id` (line 56). `teardown` has no ownership check (that the jail's jid equals the one this create produced; `state.jid` is only set at line 66 after success).
- Fix: in the rescue path only remove a jail if `handle` was actually created in this call (`state.jid != 0` and the jid matches). Check `Jail.find(id)` before doing any work and raise `AlreadyExistsError`. Track "rctl rules added by this call" (the rules returned from `Rctl.add`) and remove exactly those.
- Control: `Runtime#create` refuses with `AlreadyExistsError` when a jail of that name (`Jail.find(id)`) or a state entry (lstat, no follow) exists. On failure the full teardown runs only if `spec.create` returned (a jail created by this call); before that, `Spec#create` already rolls back its own mounts, devfs ruleset and rctl rules, and only the new state dir is removed. `teardown` removes the jail and its rctl rules only if the jail's jid equals the recorded `state.jid` (a jail with the name but another jid, or a state that never got a jid, is left alone); mounts and ruleset are still undone. `start` refuses when the found jail's jid differs from `state.jid`.
- Test: spec/oci/runtime_root_spec.cr "does not touch a foreign jail ... (JAIL-3)" (root only, not run here).
- Residual risk / behaviour change: a jail created by another tool between the check and `spec.create` still makes create fail (JAIL_CREATE) and is then not touched. rctl rules are removed by subject name (not per rule) when the jail is ours.
#### JAIL-4 Cpuset list parsing allocates the whole range before validating it (untrusted `cpu.cpus`)
- Severity: medium
- Status: fixed
- Where: cpuset/cpu_list.cr:46-59 (`parse_list`, `(first..last).to_a`) and 14-18 (`cpus.to_a` for Range), then the range check at 19-21; reached from oci/converter.cr:405-411 and jail/spec.cr:345.
- Class: resource exhaustion / parsing untrusted input
- Attacker / precondition: author of config.json (`linux.resources.cpu.cpus` or `freebsd.resources.cpu.cpus`, string field with no length check).
- Impact: `"cpus": "0-2147483647"` makes `parse_list` build a roughly 8 GiB array (several such parts add up) before the 0..1023 check, so `OCI.convert` (and a daemon using it) runs out of memory or aborts instead of raising `InvalidConfigError`. The `ArgumentError` rescue at converter.cr:408 only helps once the allocation succeeded.
- Evidence: `flat_map` returns the expanded array; validation happens afterwards in `list`. Verified by reading; not executed (it would allocate GBs).
- Fix: validate bounds in `parse_list` before expanding (`raise unless 0 <= first <= last < 1024`) and check `Range` bounds before `to_a`. Cap the string length.
- Control: cpuset/cpu_list.cr validates bounds before expanding: `MAX_CPUS = 1024`; ranges (`Range` and `"a-b"` text) are checked against 0..1023 before `to_a`, digit strings that overflow Int32 are out of range, text longer than `MAX_LIST_LENGTH` (4096 bytes) is refused. OCI turns the ArgumentError into InvalidConfigError.
- Test: spec/cpuset/security_spec.cr (huge ranges, overlong list, ordinary lists), spec/oci/policy_spec.cr "rejects a huge cpu range without allocating it".
- Residual risk / behaviour change: none for valid input; ranges such as `1000..1024` now raise earlier (same exception class, ArgumentError).
#### JAIL-5 Jailed child (and bhyve) inherit every non-CLOEXEC fd of the parent; libvmmapi's fds are such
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
#### JAIL-6 Jailed process stays in the caller's session with the caller's controlling terminal (TIOCSTI), host groups and environment
- Severity: medium (low if stdio is never inherited)
- Status: partly-fixed
- Where: jail/process.cr:85-131 (no `setsid`), oci/runtime.cr:84-86 (default `Inherit` stdio), 278 and 287-297 (the non-root path ignores `input/output/error` and always inherits), 270-274 (root path does not `setgroups`), jail/process.cr:311 (`ENV.to_h` merged unless `clear_env`).
- Class: privilege and sandboxing
- Attacker / precondition: code running in a jail started from an interactive terminal (the OCI `start` default, or `Jail#spawn(output: :inherit)`).
- Impact: the child is in the same session and process group with the tty as controlling terminal, so it can use TIOCSTI/job control signals to push keystrokes into the host shell that started it. This part is from knowledge of FreeBSD tty semantics; I did not test it. For the root path (`plan.root?`), the host's supplementary groups remain, because there is no `setgroups`. `Jail::Handle#spawn` with the default `clear_env: false` hands the whole host environment (for example `SSH_AUTH_SOCK`, tokens) to the jailed command.
- Evidence: `Launcher.launch` does `jail_attach`, `chdir`, dup2 and `execve` only. `Runtime#launch` (non-root) calls `handle.fork(chdir:, daemon:)` without passing any stdio.
- Fix: call `setsid()` in the child before `exec` (and `setgroups` with an explicit list for the root path), honour `input/output/error` in the non-root path, and default `clear_env` to true or document it prominently.
- Control: `Handle#spawn/run/fork` call `setsid(2)` in the child by default (`new_session: true`), so the command has no controlling terminal; `groups:` replaces supplementary groups (OCI's root path passes `[]`); OCI's non-root path now honours `input/output/error` (Close -> /dev/null in the jail, FileDescriptor -> dup2, Inherit unchanged); doc comments state that `clear_env: false` hands over the whole environment.
- Test: spec/jail/security_spec.cr "session and groups (JAIL-6, root)" (root only, not run here); `Runtime.redirect_stdio` is not covered unprivileged.
- Residual risk / behaviour change: the default `clear_env` stays false (compatibility); callers running untrusted code must pass `clear_env: true`. `new_session: true` is the new default: interactive shells started with `Inherit` lose job control/Ctrl-C delivery unless `new_session: false`. Pipes/IO streams are not supported for `OCI start` (as before).
#### JAIL-7 bhyve VNC password (and other secrets) are placed on the bhyve command line
- Severity: medium
- Status: fixed
- Where: bhyve/spec.cr:518-523 (`framebuffer password:`), 651-657 (`to_args`: `-o pci.0.N.0.password=...`), 279 (`fw_cfg string:`), 289 (tpm path), 313 (smbios values).
- Class: network/crypto (credential handling)
- Attacker / precondition: any local user on the host (default `security.bsd.see_other_uids=1`) can read `ps -auxww` / `procstat -c` of the bhyve process.
- Impact: the VNC password is visible to all local users for the lifetime of the guest, so they can take over the guest console.
- Evidence: `options["password"] = password` followed by `args << "-o" << "#{key}=#{value}"`; bhyve (`-k` config file) is not used by `Guest`.
- Fix: write the configuration to a 0600 file (`Spec#to_s` already produces a bhyve `-k` file) created with `O_EXCL` in a 0700 directory and pass `-k`, or document that `password:` is process-visible.
- Control: `Spec#secret_keys` tracks the VNC password; `Spec#to_args(secrets_file)` omits secrets from `-o` and passes `-k file`; `Guest.launch` writes them with `Guest.with_secrets_file` to a 0600 file (SafeFS, no overwrite) in a fresh 0700 directory under the temp dir and removes both when bhyve has started (or on any failure). A password with newline/CR/NUL is refused (would inject config lines).
- Test: spec/bhyve/security_spec.cr "FreeBSD::Bhyve secrets (JAIL-7)".
- Residual risk / behaviour change: `Spec#to_args` without argument (public API) still puts the password in the arguments, documented. fw_cfg `string:` values and other spec values remain on the command line. The temp dir comes from `Dir.tempdir` (honours TMPDIR); a guest start needs a writable temp dir.
#### JAIL-8 bhyve error output is buffered without a limit
- Severity: low
- Status: fixed
- Where: bhyve/guest.cr:33,88-93 (`IO.copy(pipe, errors)` into `IO::Memory`), 228-230
- Class: resource exhaustion
- Attacker / precondition: a guest that makes bhyve log continuously (for example when `verbose_msr`, spec.cr:229, is on; other bhyve messages are guest-triggerable too, which I did not enumerate).
- Impact: the memory of the managing process grows without bound for the life of the guest. The reader is started in `initialize` and is never truncated.
- Fix: keep only the last N KiB (ring buffer) of stderr.
- Control: bhyve's stderr is copied through `Guest.copy_tail`, keeping only the last 64 KiB (`ERROR_OUTPUT_LIMIT`).
- Test: spec/bhyve/security_spec.cr "FreeBSD::Bhyve error output (JAIL-8)".
- Residual risk / behaviour change: `error_output` and the GuestError text now show only the last 64 KiB. bhyveload's output is still captured whole (short-lived).
#### JAIL-9 VM name beginning with `-` becomes an option of bhyve/bhyveload
- Severity: low
- Status: fixed
- Where: bhyve/vm.cr:98-106 (`valid_name?` allows leading `-`), bhyve/spec.cr:655 (`args << @name`), bhyve/guest.cr:114 (`args << spec.name`)
- Class: process execution (argument injection)
- Attacker / precondition: whoever supplies the VM name.
- Impact: a name such as `-o` or `-S` is parsed as a bhyve/bhyveload option, since the name is the last positional argument without `--`. A name like `-h` is then reported as a usage error; a crafted one changes behaviour.
- Fix: reject names starting with `-` in `valid_name?` (or insert `--` before the name; both programs use getopt).
- Control: `VM.valid_name?` rejects names starting with `-` (bhyve/vm.cr), so Spec, Guest and VM.open raise InvalidError.
- Test: spec/bhyve/security_spec.cr "FreeBSD::Bhyve VM names (JAIL-9)".
- Residual risk / behaviour change: VMs that already exist with a leading-dash name cannot be opened by this library.
#### JAIL-10 `Spec#host_mounts` joins the mount point without normalising `..`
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
#### JAIL-11 `Rctl.load_conf(replace: true)` removes all limits first and swallows errors when restoring
- Severity: low
- Status: fixed
- Where: rctl/conf.cr:46-57 (lines 49-56), `previous.each { |rule| add(rule) rescue nil }`
- Class: authorization (fails open)
- Attacker / precondition: a conf file that is rejected by the kernel (one bad rule); needs root already.
- Impact: between `clear` and `add` every process runs without its limits, and if the restoration of a previous rule fails the limit is gone silently, with only the original error raised.
- Fix: add the new rules first (tagged), then remove the old ones that are not in the new set; log or aggregate the restore failures.
- Control: `Rctl.load_conf(replace: true)` now adds the file's rules not yet present first, then removes the database rules that are not in the file, collecting removal failures and raising the first after all were attempted (`Rctl.replace_plan` computes the sets). No limit is dropped in between and a refused new rule leaves the old database untouched (the added ones are rolled back by `add`).
- Test: spec/rctl/security_spec.cr "replace_plan (JAIL-11)"; the kernel round trip is covered only by the existing root spec (not run here).
- Residual risk / behaviour change: for a moment both old and new rules for one subject coexist (the stricter wins); that is the intended trade for never having none.
#### JAIL-12 Throttle pipe numbers are chosen without a lock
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
#### JAIL-13 OCI tmpfs size can wrap to 0 (unlimited); other numeric conversions
- Severity: low
- Status: fixed
- Where: oci/converter.cr:320-321 (`match[1].to_u64 << shift`), 401 (`quota.to_u64 * 100`)
- Class: memory safety (unchecked integer conversion)
- Attacker / precondition: config author, who wants to get a limit removed.
- Impact: `<<` on UInt64 silently drops bits, so a size such as `17179869184g` (2^34 GiB) becomes 0, which tmpfs treats as unlimited, instead of being rejected. `*` raises `OverflowError` for a huge cpu quota instead of `InvalidConfigError` (a crash, not a bypass).
- Fix: check `number > (UInt64::MAX >> shift)` before shifting; use checked conversion and convert OverflowError to `InvalidConfigError`.
- Control: converter.cr: tmpfs `size` uses a checked `to_u64?` and `number > UInt64::MAX >> shift` before shifting (InvalidConfigError "too large"); the cpu quota percent is computed in UInt128 and refused above UInt64::MAX.
- Test: spec/oci/policy_spec.cr "FreeBSD::OCI numeric limits (JAIL-4, JAIL-13)".
- Residual risk / behaviour change: none for valid configs.
#### JAIL-14 OCI runtime state root: no check of owner or mode of an existing root; unbounded read of config.json
- Severity: low
- Status: fixed
- Where: oci/runtime.cr:37 (`root` is caller supplied), 52 and 195 (`mkdir_p` does not fix modes), 196 (lock file opened by path), 90-91,203-206,50 (`File.read` of config.json and state.json); oci/config.cr:271-275
- Class: filesystem (symlink/ownership), resource exhaustion
- Attacker / precondition: a custom `Runtime.new(root)` located in a directory writable by others, or a bundle whose `config.json` is a FIFO, `/dev/zero` or a huge file (File.read follows symlinks).
- Impact: with a writable root an attacker can pre-create `<id>.lock` as a symlink (the lock is truncated, 0600 mode is only used at creation) and replace state.json, whose `mounts` list is unmounted and whose `jail` name is removed as root by `teardown`. A FIFO or device as config.json blocks or exhausts memory. The default `/var/run/freebsd-oci` is root-only on a normal system.
- Fix: `lstat` the root and require uid 0 and no group/other write; open the lock with `O_NOFOLLOW`; read config.json with a size cap and require a regular file.
- Control: `Runtime#prepare_root` (every operation) refuses a state root that is a symlink, not owned by the effective uid or root, or writable by group/others (`Runtime.check_root_stat!`); the lock file is opened `O_NOFOLLOW` without truncation; state.json is read through `SafeFS.read_file` (regular file, no symlink, at most 1 MiB) and validated (`Runtime.check_state!`: id and jail equal the id, mount paths absolute without `..`); the state dir is removed with `SafeFS.remove_tree`. `Config.from_file` reads through SafeFS: regular file, no symlink, at most 4 MiB (`Config::MAX_SIZE`).
- Test: spec/oci/policy_spec.cr "Config.from_file (JAIL-14)" and "Runtime state root (JAIL-14)".
- Residual risk / behaviour change: a config.json that is a symlink is now refused; a state root that existed with mode 0775 or similar now raises until it is chmod'ed. Directories above the root are not checked.
#### JAIL-15 `Runtime#alive?` fails open when the jail's process list cannot be read
- Severity: low
- Status: fixed
- Where: oci/runtime.cr:224-235 (`processes.nil? || ...`, line 233-234), then 104-113 (`LibC.kill(state.pid, number)`), 216-222
- Class: authorization (fails open) / signals
- Attacker / precondition: the recorded pid has exited and been reused while `handle.processes` errors (for example procstat failure); needs a privileged caller anyway.
- Impact: the container is still reported `running` and `kill` sends the signal to the unrelated process that now has that pid. The `waitpid` and `kill(pid, 0)` checks at 228-232 do not prove identity.
- Fix: treat a failure to list processes as "unknown" (raise), and verify the pid belongs to the jail before signalling (`pdkill` on a process descriptor kept from `start` is better, but the descriptor is closed at 279/282).
- Control: `Runtime#alive?` raises `Error` ("cannot tell whether container ... is running") when the jail's process list cannot be read, instead of answering alive; the answer requires the recorded pid to be in the list. `kill` and `state` go through `refreshed`, so no signal is sent on an unknown answer.
- Test: spec/oci/policy_spec.cr "liveness (JAIL-15)" covers only the pid comparison; the error path needs a jail (root).
- Residual risk / behaviour change: `state`/`kill`/`delete` can now raise instead of reporting `running` when procstat fails. A window between the check and `kill(2)` remains (a process descriptor kept from `start` would close it; not done).
#### JAIL-16 Jail handles by jid are reused across removal (spawn/remove/update by number)
- Severity: info
- Status: accepted
- Where: jail/process.cr:95 (`jail_attach(jid)` when no descriptor), jail/handle.cr:183-184, 215 (`jid` based update); jail/api.cr:33-45 (`Jail.find` returns jid handles); oci/runtime.cr:93,225
- Class: privilege and sandboxing (TOCTOU on an identifier)
- Impact: if a jail is removed and another is created with the same jid between lookup and use, the operation applies to the other jail. Jids increase monotonically so reuse needs a wraparound, which makes this theoretical; descriptor handles (`Jail.open`) are not affected.
- Fix: have `Jail.find` open a descriptor on FreeBSD 15 (`Jail.open`) for long-lived handles, as the code already supports.
- Control: unchanged (info). `Jail.find` still returns jid handles. The OCI runtime now compares the found jail's jid with the jid recorded at create (`start`, `teardown`), which covers the container case.
- Test: none specific (see JAIL-3).
- Residual risk / behaviour change: jid reuse needs a wraparound; descriptor handles (`Jail.open`) remain the recommended long-lived form.
#### JAIL-17 MAC bsdextended rule DSL passes some strings through unvalidated
- Severity: low (could not verify)
- Status: fixed
- Where: mac/bsdextended.cr:265-267 (`mode(letters : String)` is stored unchecked), 308-309 (`type_letters` returns a String as is), 277-282 (`id_condition` rejects only ' ' and empty, not tab/newline), 251 (`filesys`), 269-275 (`to_s`)
- Class: parsing untrusted input (injection into a generated rule)
- Attacker / precondition: an application that feeds untrusted strings into `RuleBuilder`.
- Impact: extra clauses (for example `\tobject uid 0 ...`) could be spliced into the rule text sent to libugidfw. I did not verify how libugidfw tokenises whitespace, so whether this changes the rule is unconfirmed. libugidfw may reject trailing tokens after `mode`.
- Fix: whitelist `[A-Za-z0-9_:./-]` for uid/gid/filesys values and `[arswxn]*` / `[ardbclsp]*` for letters.
- Control: bsdextended RuleBuilder whitelists values: uid/gid/jail/filesys must match `[A-Za-z0-9_:.\/-]+` (one token), `mode(letters)` must match `[arswxn]+`, type letters `[ardbclsp]+`; otherwise `MAC::InvalidError`.
- Test: spec/mac/security_spec.cr "rule builder input (JAIL-17)".
- Residual risk / behaviour change: a file system path containing spaces or other characters is no longer accepted in `filesys:` (it could not be tokenised by ugidfw anyway). `Rule.parse(text)` of arbitrary text is unchanged: it is passed to libugidfw as written.
### Not reviewed / limits
- Nothing was executed (no jail, mount, bhyve or rctl calls): all findings come from reading the code, except the libvmmapi disassembly (JAIL-5). JAIL-6 (TIOCSTI/session semantics) and the nested-mount case of JAIL-2 rely on FreeBSD kernel behaviour I know but did not test. JAIL-3 and JAIL-15 are code-path reasoning only.
- Out of my directories and not reviewed: Mount (spec.cr, api.cr), Devfs (rule parsing and ruleset code), Net, PF, Dummynet, Procstat, Sysctl, Kld, AtomicFile and Privdrop internals. They were read only where the areas above call into them (nmount follows symlinks, devfs rule words, privdrop failures raise).
- bhyve internals (what bhyve(8) does with `fw_cfg` `string=`/`file=` values containing commas, whether guests can make it log unboundedly) and libugidfw's tokenizer were not checked.
- The jail/bhyve/oci/rctl/cpuset/mac spec/ directory and shell scripts were not reviewed.
- Windows or non-FreeBSD stubs (`UnsupportedPlatformError` branches) were skipped.


## Packages, images, config generation: pkg, release, archive, cloud_init, unbound

Scope: src/freebsd/{pkg,release,archive,cloud_init,unbound}/*.cr, the five entry files and the four READMEs. Paths below are relative to `src/freebsd/`.

### Controls already in place
- release/image.cr:85-86 `Image.new` validates `version` (`\A\d+\.\d+\z`) and `branch` (`\A[A-Z]+[0-9]*\z`). `file_name` and `url` are built only from these and from enums (image.cr:127-143). No traversal through `File.join(directory, file_name)` (image.cr:186).
- release/image.cr:108 `Image.parse` takes `File.basename` and matches an anchored whitelist regex (image.cr:68).
- release/http.cr:27 Only `http`/`https` schemes with a host are followed. http.cr:25 and :56-58 bound the redirect count (default 8).
- release/http.cr:32-35 `HTTP::Client.new(uri)` uses Crystal's default TLS client context (peer and hostname verification on). Connect, read and write timeouts are set (30 s). `OpenSSL::Error` is mapped to `DownloadError` (http.cr:51), so a failed TLS verification is not swallowed.
- release/http.cr:98,126 Download goes to `path.part` and is renamed on completion. http.cr:150-152 raises on a short download when the total is known.
- release/image.cr:189-201 Image checksum is verified after download. A mismatch deletes the file and raises. A cached file is reused only if its hash matches.
- release/checksum.cr:122-129 `Checksums.parse` accepts only the exact digest lengths (64/128 hex). Comparison is on algorithm and lower-cased hex (checksum.cr:90).
- release/image.cr:229 `fsync` of the extracted image by default. release/README.md:13 and release.cr:22-26 state plainly that CHECKSUM files are unsigned and only TLS vouches for them.
- archive/*: nothing here touches the filesystem. Reader and Writer work on `IO` only (reader.cr, writer.cr). Entry paths are returned as data and never opened, so extraction path traversal is out of scope for this library.
- archive/reader.cr:49,58-69 The `Box`ed `Source` is held in `@source` and `@box` for the reader's lifetime. The read callback is a non-closure `Proc` and rescues every exception (`-1` plus `archive_set_error`). Exceptions do not unwind through libarchive here.
- archive/reader.cr:71-77 and writer.cr:61-66 The handle is freed on open failure. `close`/`finalize` are idempotent (`@closed`).
- archive/reader.cr:141 `archive_read_data` is bounded by `slice.size`. A negative return raises.
- archive/entry.cr:76-78 and :65 NULL pathname/uname/symlink pointers are handled (`str` returns nil, pathname falls back to `""`).
- archive/writer.cr:262-263 volume id is limited to 32 bytes and rejects `,`, so it cannot inject libarchive options. writer.cr:127 `add_file(io)` raises if the source ends early.
- archive/writer.cr:31 The iso9660 writer buffers in a libarchive temp file. libarchive's `__archive_mktemp` is mkstemp-based. I did not verify this in the binary.
- cloud_init/crypt.cr:16-21,42 `Crypt.sha512` validates salt (`[./0-9A-Za-z]{1,16}`), rounds (1000..999999999) and rejects a NUL in the password. crypt.cr:15,29 salt from `Random::Secure`. crypt.cr:44 `crypt_r` with a caller buffer (thread-safe). `CryptData` layout matches `struct crypt_data` (int + 256 bytes, lib_crypt.cr:7-10). crypt.cr:48 rejects `*0`/`*1` failure strings.
- cloud_init/yaml_support.cr:17,43 and user_data.cr:305 Documents are serialised through the std `YAML::Any` writer, so values are quoted by the emitter. No string concatenation builds YAML, so a newline or colon in a hostname/key/command cannot add keys.
- cloud_init/user_data.cr:85,287-298 `ChpasswdUser` forces `type: text` for non-hash passwords, and warnings flag a non-hash `passwd:` that would be stored verbatim. seed.cr:38-40 and :45 warn on bad user-data headers and unsupported network sections.
- cloud_init/seed.cr:55 Seed entry names are fixed literals (`meta-data`, `user-data`, ...). No user-controlled name reaches the ISO, so no path traversal in the seed.
- unbound/record.cr:92-100 `Record.fqdn` is a strict anchored whitelist (`[A-Za-z0-9_*-]{1,63}` labels, 254 bytes max). It is used for every name and target, including PTR/CNAME/NS/MX/SOA targets.
- unbound/record.cr:25-26 type is `\A[A-Z0-9]+\z`. rdata rejects `'`, CR, LF, NUL. ttl must be >= 0. record.cr:102-106 A/AAAA go through `inet_pton` (names.cr:40-46) and a family check.
- unbound/record.cr:63-72,108-119 `Record.txt` escapes `"` and `\`, writes `'` as `\039`, and encodes every non-printable byte as `\DDD`. It limits each string to 255 bytes.
- unbound/config.cr:74-76 `check_value` rejects control characters, quotes and backslash. config.cr:98 option names are `\A[a-z0-9-]+\z`. config.cr:89 the access-control action is an enum whitelist. config.cr:13,36 forward and stub addresses are checked.
- unbound/control.cr:130-131 command lines reject NUL, CR and LF. Data lines also reject `\x04` (end-of-data). The wire protocol cannot be split into extra commands.
- unbound/control.cr:157,163 connect and read/write timeouts. unbound/zone.cr:67 type keyword comes from an enum. Zone names go through `fqdn`.
- pkg/ensure.cr:40 `bootstrap!` uses an absolute stub path and an argv array with no shell (`Process.run(stub, ["bootstrap","-y"])`), stdin closed. The stub verifies the first pkg package.
- pkg/lib_pkg.cr:45-48 and package.cr:368-393 The `struct pkg_el` layout (8-byte payload plus type) matches /usr/local/include/pkg.h:620-628 (pkg 2.9.4). The type is checked before the payload is read. The element is freed after the copy.
- pkg/jobs.cr:177-182 `names.map(&.to_unsafe)` keeps both the strings and the argv array live across the call. pkg/jobs.cr:96-97 jobs freed in `ensure`. pkg/database.cr:63-65 lock released and handle closed on failure.
- pkg/job_flags.cr and pkg/add_flags.cr bit values match pkg.h (PKG_FLAG_* at pkg.h:405-424, PKG_ADD_* at :1098-1106). The explicit gap at bit 1 is handled.
- pkg/database.cr:218-228 `with_exclusive_lock` and `transaction` release and rollback in `ensure`/`rescue`.

### Findings

#### PKG-1 `CloudInit.rearm` follows symlinks inside a mounted (guest-controlled) root
- Severity: high (when the clone is tenant or guest controlled, the intended use of the `root` argument); low if the root is trusted.
- Status: fixed
- Where: cloud_init/rearm.cr:35-38 (`etc/ssh`), :43-47 (`root`, `home/*` then `.ssh/authorized_keys`), :52-53 (`var/cache/nuageinit/*`), :58-59 (`etc/hostid*`), :63 (`File.write(root/firstboot)`), :72-75 (`File.delete`).
- Class: filesystem (symlink following, path resolution outside the intended root).
- Attacker / precondition: the contents of the cloned disk mounted at `root` are controlled by the guest or tenant. The caller is root on the host (needed to delete files). The README says rearm works on "the mount point of the clone".
- Impact: the guest can make the host delete or truncate host files. Intermediate path components are resolved by the host kernel, so an absolute symlink in the clone (`/etc` -> `/etc`, `/home/x` -> `/root`, `/var/cache/nuageinit` -> `/usr/local/bin`) points at the host's tree, not at the clone's. Examples:
  - `home/evil -> /root` makes rearm delete the host `/root/.ssh/authorized_keys`.
  - `etc/ssh -> /etc/ssh` (via an `etc` symlink) deletes the host's `ssh_host_*` keys.
  - `var/cache/nuageinit -> <any dir>` deletes every regular file in that host directory, until the first subdirectory makes `File.delete` raise.
  - A symlink `/firstboot -> /etc/master.passwd` makes `File.write(..., "")` (open O_WRONLY|O_CREAT|O_TRUNC, follows the link) truncate the host's `/etc/master.passwd`.
- Evidence: `File.join(root, ...)` is used for every path. Only existence and `File.directory?`/`File.symlink?` checks are made, and they are made on the path as a whole (rearm.cr:27,47,68). `File.delete` unlinks only the last component. All earlier components are resolved against the host. The ordering of the checks (`File.exists?` then `remove`) is also a TOCTOU, but a static symlink is enough.
- Fix: resolve the root once with `File.realpath` and walk each component with `openat(O_DIRECTORY|O_NOFOLLOW)` from an fd of the root (`unlinkat`/`openat(O_NOFOLLOW|O_CREAT|O_EXCL)` for the final file). Or run the operation in a child that is `chroot`ed or capability-sandboxed (Capsicum `cap_enter` with only the root directory fd). At minimum `lstat` every component and refuse symlinks. Write `firstboot` with `O_NOFOLLOW`.
- Control: `CloudInit.rearm` (src/freebsd/cloud_init/rearm.cr) never resolves a path through the kernel. Directories are opened with `SafeFS.walk` from a descriptor of the root (`Resolve::Beneath`: relative links that stay inside the root, such as the stock `/home -> usr/home`, work; absolute or escaping links raise `SafeFS::SymlinkError`), children are listed through that descriptor, entries are removed with `SafeFS.remove_tree` (`unlinkat`, symlinks unlinked and never followed) and `/firstboot` is written last with `SafeFS.write_file` (O_EXCL temp file, rename; a symlink at `firstboot` raises). A hostile tree makes rearm stop with an error and the host untouched.
- Test: spec/cloud_init/hardening_spec.cr "FreeBSD::CloudInit.rearm on a hostile root" (home/x -> outside, root -> outside, home/evil/.ssh -> outside, etc/ssh -> outside, etc -> outside, var/cache/nuageinit -> outside, firstboot -> outside file, symlinked authorized_keys, symlinked host key, NUL root, stock /home -> usr/home, cache subdirectories).
- Residual risk / behaviour change: rearm raises `FreeBSD::SafeFS::Error` (not only `ValidationError`) on a hostile or symlinked tree; entries handled before the failing one stay removed. A symlinked user home inside /home that points out of /home (even inside the root) is refused instead of followed. Concurrent modification of the clone by a running guest during rearm is not defended against (the clone must not be running).
#### PKG-2 `Seed#write_file` writes secrets through a predictable, follow-symlink temp file with default (world-readable) mode
- Severity: medium
- Status: fixed
- Where: cloud_init/seed.cr:70-78 (also seed.cr:33-50 for what the image contains).
- Class: filesystem (predictable temp file, symlink following, secret in world-readable file, no fsync).
- Attacker / precondition: a local user who can create files in the seed's directory (a shared directory such as /tmp or /var/tmp, or any group-writable VM directory), or who can read it. The victim is a root caller.
- Impact:
  - Arbitrary file overwrite: the attacker pre-creates `<path>.tmp<pid>` as a symlink to a target. `File.open(temp, "w")` follows it and truncates the target. The pid range is small.
  - The seed holds crypt hashes, `plain_text_passwd`, `ssh_keys` host private keys and `runcmd`s. The file is created 0666 & ~umask (normally 0644), so other local users can read it.
  - A crash after the rename but before the data hits disk can leave an empty or partial seed (no `fsync`).
- Evidence: `temp = "#{path}.tmp#{Process.pid}"` (seed.cr:71). `File.open(temp, "w")` is O_WRONLY|O_CREAT|O_TRUNC with the default mode (no O_EXCL, no O_NOFOLLOW, no explicit permissions). `File.rename` follows (seed.cr:73-74). There is no `fsync` of the file or the directory.
- Fix: open the temp file with `O_CREAT|O_EXCL|O_NOFOLLOW|O_WRONLY` and mode 0600, with a random suffix. `fsync` the file, `rename`, then `fsync` the directory. Allow a mode parameter (the seed is meant to be attached to a VM, so 0600 or 0640 is enough).
- Control: `Seed#write_file(path, mtime:, mode: 0o600)` (cloud_init/seed.cr) builds the image in memory and calls `SafeFS.write_file(nil, path, ...)`: random-named temp file in the same directory created `O_EXCL|O_NOFOLLOW`, `fchmod` to *mode* (default 0600), fsync, rename, directory fsync. A symlink or non-regular file at *path* raises `SafeFS::SymlinkError`/`NotRegularError`.
- Test: spec/cloud_init/hardening_spec.cr "Seed#write_file hardening" (mode 0600 default and `mode:`, planted symlink at the target and at the old `path.tmp<pid>` name, no stray temp files).
- Residual risk / behaviour change: default file mode changes from 0644 to 0600 (pass `mode: 0o644`/`0o640` when a hypervisor running as another user reads the seed); an existing symlink at *path* is now an error instead of being replaced. The ISO content itself still carries secrets (PKG-17).
#### PKG-3 HTTP downloader follows https -> http redirects, and the checksum travels over the same channel
- Severity: medium
- Status: fixed
- Where: release/http.cr:27 (scheme check), :40-41 (redirect target), release/image.cr:67,83,158-165 (mirror, `fetch_checksum`).
- Class: network/crypto (TLS downgrade, checksum trust).
- Attacker / precondition: an on-path network attacker, or any party that can make the mirror/CDN answer with a redirect. The default mirror is HTTPS, but `Image.new(mirror: "http://...")` is accepted silently.
- Impact: after a `Location: http://...` redirect, the image and/or CHECKSUM file are fetched in clear text. An attacker controlling the CHECKSUM response (also downgraded) can serve a matching image. The result is a trojaned disk image that `Image#extract` writes to a device. The README says TLS is the only authenticity check, so the downgrade removes that check completely.
- Evidence: `uri.scheme.in?("http", "https")` is applied to every hop (http.cr:27). There is no check that a redirect from https stays on https, or that a redirect stays on the same host. `uri.resolve(location).to_s` is followed unconditionally. `Image#download` fetches the CHECKSUM through the same `Http.get` (image.cr:188, :159) with the same redirect rules.
- Fix: refuse a redirect from `https` to `http` (raise `DownloadError`). Optionally add `allow_insecure: false` and require `https` for the initial URL. Optionally pin redirects to the same host or an allow-list. Document that `mirror:` over http gives no authenticity.
- Control: `Http.get` (release/http.cr) tracks whether the previous hop was `https` and raises `DownloadError` ("refusing redirect from https to http") on a redirect to `http`. The CHECKSUM remains unsigned and fetched from the same mirror; docs (release.cr, release/README.md, `Http`, `Image#download`) state that verification detects corruption only and that an `http://` mirror gives no authenticity.
- Test: spec/release/hardening_spec.cr "refuses a redirect from https to http" (real TLS server with a throw-away cert), "still follows http to http redirects".
- Residual risk / behaviour change: an `http://` URL given by the caller (initial URL, `Image.new(mirror: "http://...")`) is still accepted, no `allow_insecure` switch was added (would break the local-server specs and callers with internal mirrors); no signature verification (FreeBSD does not sign VM-IMAGE checksums), pin `checksum:` for more.
#### PKG-4 `.part` file opened with follow-symlink/truncate, resume trusts the existing part; verified file re-opened later (TOCTOU)
- Severity: medium (low when the target directory is root-owned and private)
- Status: fixed
- Where: release/http.cr:98-102 (part path, resume), :110 (`File.open(part, append ? "a" : "w")`), :107-111 (206 append), :126 (rename); release/image.cr:189-201 (verify after rename), :211-216 and :226 (`extract`/`decompress` re-open `source` and open `destination` with `"w"`).
- Class: filesystem (symlink following, predictable name, TOCTOU) and parsing untrusted input.
- Attacker / precondition: a local user with write access to the download directory (for example a shared cache directory), or a remote server for the 206 behaviour.
- Impact:
  - `<image>.part` is predictable. A pre-created symlink makes the root caller truncate or append to any file. A pre-created regular file is used as the resume prefix.
  - The rename and the checksum verification happen on the path, and `extract` later re-opens the same path. Another user can swap the file between `verify_file!` and `extract` (or between the "reuse if verified" check at image.cr:189 and the later `extract`). The attacker's file is then written to the destination device (for example `/dev/zvol/...`). The checksum no longer protects it.
  - A 206 reply is appended without checking `Content-Range` starts at `offset` (http.cr:107, `total_size` only reads the end), so a wrong range yields a corrupt image. Only the final checksum, if requested, catches it. With `verify: false` nothing does.
  - `Dir.mkdir_p(directory)` (image.cr:185) creates the directory with the default mode (umask-dependent).
- Evidence: `File.open` with `"w"`/`"a"` has no O_NOFOLLOW/O_EXCL. `part = path + ".part"` is deterministic. `verify_file!` and `extract` open the path separately.
- Fix: open the part with `O_NOFOLLOW` (and `O_EXCL` for a fresh download), mode 0600. After rename, either keep the verified fd and hand it to `extract`, or re-verify while reading. Validate that a 206 `Content-Range` begins at `offset`. Create the directory with explicit mode 0700.
- Control: new src/freebsd/release/files.cr. `Http.download_file` opens the directory once and handles `<name>.part` only through `openat/renameat/unlinkat` on that descriptor: a fresh part is created `O_EXCL|O_NOFOLLOW`, mode 0600 (an existing symlink or foreign file is unlinked first); an existing part is resumed only if it is a regular file, owned by the euid, not group/other-writable, link count 1. A 206 must carry `Content-Range: bytes <offset>-`, otherwise the part is discarded and `DownloadError` raised. The checksum (when given) is computed from the same descriptor that was written, before the rename; the rename is preceded by a dev/ino comparison of name and descriptor, and the function returns a read-only descriptor of the renamed inode (verified by dev/ino again). `Image#download_file` returns it, `Image.decompress(fd, dest)` unpacks it; `Image#extract(source, dest, checksum:)` opens the source `O_NOFOLLOW` (regular files only), hashes that descriptor and decompresses the same descriptor. Destination paths are opened `O_NOFOLLOW`, created 0600. The download directory is created 0700.
- Test: spec/release/hardening_spec.cr "does not write through a symlinked .part", "does not resume a .part that is not ours alone", "creates the part with mode 0600", "rejects a 206 whose Content-Range does not start at the offset", "verifies before renaming into place", "hands out the verified descriptor, not the name", "extract refuses symlinked sources and destinations, and checks the checksum on its descriptor".
- Residual risk / behaviour change: `Image#extract`/`Image.decompress` no longer follow a symlink as source or destination (`follow_symlinks: true` restores it); sources must be regular files; destinations are created 0600. `Http.download` leaves no `.part` behind when nothing was received. The old path-based `Image#download` + `Image#extract(path)` pair still has a by-name gap unless the caller uses `download_file` or `extract(checksum:)`; renaming by descriptor does not exist on FreeBSD, so a writer to the directory can still race the final rename (detected by the identity check, which raises).
#### PKG-5 Unbounded downloads and bodies, and no overall deadline
- Severity: low
- Status: fixed
- Where: release/http.cr:69 (`response.body_io.gets_to_end`), :138-153 (`copy`), :21-23 (timeouts are per read), :99 (resume size).
- Class: resource exhaustion.
- Attacker / precondition: a malicious or compromised server, or one reached through a downgrade redirect (PKG-3).
- Impact: `get_string` (the CHECKSUM file) reads the whole body into memory with no cap. `download` writes whatever the server sends with no maximum size (disk fill). A server sending one byte every `timeout - 1` seconds is never cut off, because the timeout is per read, not total. Decompression in `Image#extract` is unbounded too (xz bomb written to a disk or device).
- Evidence: no length limit or deadline in the code above. When `Content-Length` is known the copy only checks `done != total` after the loop and does not stop early.
- Fix: cap `get_string` (CHECKSUM files are a few KB; for example 1 MiB). In `copy`, abort when `done` exceeds the declared total or a `max_size:` argument. Add an optional total deadline.
- Control: `Http.get_string` reads in 16 KiB blocks and raises `DownloadError` above `max_bytes` (default 1 MiB, also checks `Content-Length` first). `Http.download` caps at `max_bytes` (default 16 GiB; announced total checked before the copy, running count during it; more data than announced is an error; an over-limit part is deleted) and accepts `deadline:` (total time; checked on every read, so it is `deadline` plus at most one `timeout`). The same options exist on `Image#download`.
- Test: spec/release/hardening_spec.cr "caps get_string by Content-Length and by what actually arrives", "caps a download and leaves nothing behind", "stops a download that trickles past the deadline" (deadline 500 ms against a 4 s trickle, one-sided).
- Residual risk / behaviour change: no default `deadline`. Decompression in `Image#extract` is not bounded (an xz bomb is limited only by the destination; use a size-limited device/file).
#### PKG-6 `archive_read_support_filter_all` enables external-program decompressors (PATH lookup) for untrusted input
- Severity: medium (conditional on the tools being installed)
- Status: fixed
- Where: archive/reader.cr:52 (`archive_read_support_filter_all`), :53-57; used by `Reader.new`, `Reader.decompress`, `Image.decompress` (release/image.cr:244).
- Class: process execution (untrusted data selects a helper binary) and parsing untrusted input.
- Attacker / precondition: the archive or compressed stream is attacker controlled (for `Reader`; `Image.decompress` passes `filter: "xz"` but the filter check happens after libarchive already auto-detected and possibly spawned a helper). A helper (`lrzip`, `grzip`, `lzop`) is installed and found in the caller's `PATH`.
- Impact: libarchive forks and execs `lrzip -d -q`, `grzip -d` or `lzop -d` through `PATH` (and the inherited environment) on data with the matching magic bytes. That runs a third-party parser on untrusted input with the caller's privileges and fd table. It is an extra attack surface, a PATH-hijack primitive, and a fd-inheritance risk.
- Evidence: I verified that the base `/usr/lib/libarchive.so.7` contains the strings `lzop -d`, `grzip -d`, `lrzip -d -q` (strings output). `support_filter_all` registers all filters, including those. The code never restricts the set.
- Fix: register only the filters needed (`archive_read_support_filter_xz`/`zstd`/`gzip`/`bzip2`, and `none`), or expose them as arguments. For `Image` use `archive_read_support_filter_xz` only. Likewise register only the formats needed instead of `format_all` (the large 7zip/rar/lha parsers).
- Control: archive/reader.cr `Reader.enable_filters` registers only the filters implemented inside libarchive (gzip, bzip2, xz, lzma, zstd, lz4, compress) instead of `archive_read_support_filter_all`, so lzop/grzip/lrzip (and lzip built without liblzma) are never spawned from untrusted input. lib_archive.cr declares the individual `archive_read_support_filter_*` functions.
- Test: spec/archive/hardening_spec.cr "does not run helper programs found through PATH for lzop/grzip/lrzip input" (fake helpers first in PATH, marker file; fails against `filter_all`), "still reads gzip, bzip2, xz, zstd and compress input"; existing round trip/xz specs.
- Residual risk / behaviour change: input in lzop/grzip/lrzip format is now passed through as raw bytes (or fails) instead of being decompressed. A libarchive built without liblzma/bzip2/zstd/lz4 could still fall back to an external program for those four; the FreeBSD base libarchive has them built in. `archive_read_support_format_all` is unchanged (formats not narrowed).
#### PKG-7 `Archive::Entry.from_handle` can raise `ArgumentError` on crafted headers
- Severity: low
- Status: fixed
- Where: archive/entry.cr:64 (`Time.unix(archive_entry_mtime.to_i64)`), :66 (`mode & 0o7777`).
- Class: parsing untrusted input.
- Attacker / precondition: a crafted tar/pax/zip with an out-of-range mtime.
- Impact: `Reader#next_entry` raises `ArgumentError` instead of the documented `ReadError`. Callers that rescue only `Archive::Error` crash. I verified `Time.unix(2**62)` and `Time.unix(-2**63+1)` raise `ArgumentError` in this Crystal. After the raise `@entry_open` stays true and the entry is half-consumed.
- Fix: clamp the mtime to a valid range or rescue and map to `ReadError` in `Entry.from_handle`.
- Control: `Entry.from_handle` (archive/entry.cr) clamps the mtime to the years 1..9999 (`Entry::MIN_UNIX`/`MAX_UNIX`) before `Time.unix`, so crafted headers no longer raise `ArgumentError` out of `next_entry`.
- Test: spec/archive/hardening_spec.cr "clamps an mtime beyond year 9999 instead of raising ArgumentError" (hand-built tar with a pax mtime of 1e17).
- Residual risk / behaviour change: such an entry reports 9999-12-31 as its mtime.
#### PKG-8 Entry fields are raw and unsanitised, and carry setuid bits (informational, for consumers)
- Severity: info
- Status: fixed
- Where: archive/entry.cr:18,24,31,65-70; archive/writer.cr:172,182 (`add_file`/`add_symlink` pass paths and targets unvalidated, an embedded NUL truncates the string at the C boundary).
- Class: filesystem (path traversal if a consumer extracts).
- Attacker / precondition: a consumer that extracts `entry.path` to disk, or a producer that builds archives from untrusted names.
- Impact: `entry.path` may be absolute, contain `..`, or be a symlink with an arbitrary target. `entry.mode` keeps setuid/setgid/sticky (`& 0o7777`), despite the doc "permission bits". Nothing in this library extracts, so it is not exploitable here. The README does not warn consumers.
- Fix: document it (README and `Entry` docs), or add `Entry#safe_path?` and mask the mode to 0o777 by default.
- Control: documentation only. `Archive::Entry` doc comment and archive/README.md state that path/symlink_target/mode are raw (absolute paths, `..`, setuid bits) and that consumers that extract must sanitise; the `mode` doc says it includes setuid/setgid/sticky. No code extracts entries.
- Test: n/a
- Residual risk / behaviour change: none (info finding, consumers' responsibility).
#### PKG-9 `Pkg::Event::Kind` (`PkgEventT`) does not match pkg.h of the installed libpkg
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
#### PKG-10 `Pkg::Event` payload accessors do not check the kind and several offsets are wrong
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
#### PKG-11 Exceptions from the user's event callback unwind through libpkg frames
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
#### PKG-12 `Pkg.bootstrap!` and `Pkg.init` inherit the caller's environment; libpkg lets the environment override configuration
- Severity: low
- Status: partly-fixed
- Where: pkg/ensure.cr:40-41 (`Process.run` without `env:`/`clear_env:`), pkg.cr:76-82 (`pkg_ini` reads the same environment).
- Class: process execution / privilege (environment inheritance).
- Attacker / precondition: the calling process runs as root with an environment an attacker influences (sudo with `env_keep`, a service started by a less-trusted parent).
- Impact: pkg.conf(5) says any option can be overridden by an environment variable of the same name. libpkg contains `REPOS_DIR`, `PKG_DBDIR`, `PKG_CACHEDIR`, `PKG_ROOTDIR`, `PKG_PLUGINS_DIR`, `PKG_ENV`, `SSL_NO_VERIFY_PEER`, `SSL_NO_VERIFY_HOSTNAME`, `SSL_CA_CERT_FILE`, `HTTP_PROXY` (strings verified in `/usr/local/lib/libpkg.so`). An attacker who controls them can point root's `pkg ensure` at an attacker repository, disable TLS verification and plant plugins. `bootstrap!` passes them on to `/usr/sbin/pkg`.
- Evidence: man pkg.conf (line 623: "An environment variable with the same name as the option ... overrides"). No env sanitising anywhere in pkg/ or pkg.cr.
- Fix: for `bootstrap!`, run with `clear_env: true` and a fixed `PATH`/`ASSUME_ALWAYS_YES`. For `Pkg.init`, document it, or add an option that unsets the `SSL_NO_VERIFY_*`, `REPOS_DIR`, `PKG_*` variables before `pkg_ini`.
- Control: `Pkg.bootstrap!` (pkg/ensure.cr) runs the stub with `clear_env: true`, a fixed `PATH` and only the proxy variables in `BOOTSTRAP_ENV_PASSTHROUGH` (parameter `env_passthrough`). `Pkg.init`/`init!` (pkg.cr) take `sanitize_env: false`; with `true` they delete the variables in `Pkg::UNSAFE_ENV` (REPOS_DIR, PKG_DBDIR, PKG_CACHEDIR, PKG_ROOTDIR, PKG_PLUGINS_DIR, PKG_ENV, SSL_NO_VERIFY_*, SSL_*_FILE) from the process before `pkg_ini`; docs on both explain the override.
- Test: none (needs a bootstrap or a process-wide environment change; the `bootstrap_needed?` decision specs are unchanged).
- Residual risk / behaviour change: `bootstrap!` no longer passes e.g. `SSL_CERT_FILE`/custom variables to the stub (add them via `env_passthrough`). `Pkg.init` is opt-in (default keeps the environment) so a root caller with an untrusted environment must pass `sanitize_env: true`; `Pkg.ensure` does not expose the option.
#### PKG-13 Documentation of `ForceMissing` flags is wrong in a security-relevant way
- Severity: info
- Status: fixed
- Where: pkg/add_flags.cr:21-22 ("Install even if the archive checksum does not match"), pkg/job_flags.cr:33-34 ("even if their checksum does not match the repository").
- Class: authorization / fail-open documentation.
- Impact: `PKG_ADD_FORCE_MISSING` / `PKG_FLAG_FORCE_MISSING` mean "install although dependencies are missing" (`pkg add --force-missing`: "Force the installation of the package with missing dependencies", verified in `man pkg-add`), not "skip checksum". A reader may either use it as a (non-existent) way to ignore a checksum, or believe checksums are not enforced.
- Fix: correct both comments.
- Control: pkg/add_flags.cr and pkg/job_flags.cr: the `ForceMissing` docs now say it proceeds although dependencies/requirements are missing (`pkg add --accept-missing`) and does not skip or relax checksum/signature verification.
- Test: n/a (documentation).
- Residual risk / behaviour change: none.
#### PKG-14 Raw `Unbound::Record.new` allows a backslash that breaks out of the single-quoted `local-data:` string
- Severity: low
- Status: fixed
- Where: unbound/record.cr:22-27 (raw constructor validates only `'`, CR, LF, NUL); unbound/zone.cr:68 (`local-data: '#{record}'`); unbound/record.cr:86 (`Record.parse` also uses the raw constructor).
- Class: injection into generated config (unbound.conf).
- Attacker / precondition: an untrusted value reaches the raw `Record.new(name, ttl, type, rdata)` or `Record.parse(line)` (for example a TXT/rdata from user input). The typed constructors (`a`, `aaaa`, `txt`, ...) are safe.
- Impact: an rdata ending in `\` renders `local-data: '... foo\'`. The config lexer treats `\'` as an escaped quote, so the string continues onto following lines, until a later `'`. Following directives (`local-data`, next zone, `forward-zone`) are swallowed or altered. The README claim "escaped, safe in config" (unbound/README.md:22) holds only for the typed `txt`. `Record` docs line 5 ("a rendered line can never break out of its config string") overstates it for the raw constructor.
- Evidence: record.cr:26 regex `['\n\r\x00]` does not include `\`. I did not run unbound to confirm the lexer's exact handling of `\'`; the behaviour is from unbound.conf(5)/lexer knowledge, so treat the lexer part as unverified. `escape_txt` (record.cr:108-119) escapes backslash, which is consistent with the lexer treating it as an escape.
- Fix: in the raw constructor reject `\` (or require it to be followed by a valid escape, never be the last character or precede `'`), and make `Record.parse` use a strict path.
- Control: unbound/record.cr: the raw `Record.new` (and so `Record.parse`) additionally rejects rdata that ends in an unpaired backslash (`Record.dangling_backslash?`: a backslash followed by any character is an escape pair and stays valid, which keeps `Record.txt` output and unbound's own `\"`/`\\`/`\039` output working); the class doc no longer over-claims and the README says the raw constructors only refuse quotes, line breaks, NUL and an unpaired trailing backslash.
- Test: spec/unbound/record_spec.cr "refuses an unpaired backslash that would escape the closing quote of local-data".
- Residual risk / behaviour change: the lexer behaviour of `\'` was not run against unbound; with `'` already rejected the trailing-backslash case was the only way to reach it. The raw constructor still does not validate rdata for the record type.
#### PKG-15 `Unbound::Control` over TCP is plaintext unless a context is given, and the TLS client does no hostname check
- Severity: low
- Status: fixed
- Where: unbound/control.cr:160-169 (`TCPSocket` without TLS when `@tls` is nil; `hostname: nil` for the TLS socket), :61-67 (`tls_context`).
- Class: network/crypto.
- Attacker / precondition: the caller uses a `host@port` address (documented, control.cr:32-33). An on-path attacker, or a different server whose certificate chains to the configured `ca`.
- Impact: with no context the control protocol (`local_data`, `reload`, `local_zone_remove`, ...) is sent in clear text and unauthenticated, silently (fail-open default). With a context, `OpenSSL::SSL::Socket::Client.new(tcp, context, hostname: nil)` sets no expected host name, so any certificate signed by `ca` is accepted for any server (no hostname verification; chain verification only). I did not run it to confirm that Crystal skips host checks when `hostname` is nil; this is from reading the std-lib call, so unverified.
- Evidence: control.cr:164-168. No `verify_mode` or hostname is passed.
- Fix: refuse a TCP address without a `tls` context (raise `InvalidError`, or require an explicit `insecure: true`). Pass the host as `hostname:` (and keep `verify_mode = PEER`).
- Control: unbound/control.cr: a TCP address (`host@port`) without a TLS context raises `InvalidError` before connecting unless `insecure: true` is passed; with a context the client sets `verify_mode = PEER` and passes `hostname: host` to the TLS socket so the certificate must match the address. Docs in control.cr and unbound/README.md updated.
- Test: spec/unbound/control_spec.cr "raises ConnectionError when nothing listens" (TCP without context raises `InvalidError`; with `insecure: true` a refused connection raises `ConnectionError`).
- Residual risk / behaviour change: callers of `Control.new("host@port")` without a context must now pass `insecure: true` or a context. Hostname verification with a live TLS unbound server was not run (not available here).
#### PKG-16 `Unbound::Config#option` accepts any server option, including file/code loading ones
- Severity: info
- Status: accepted
- Where: unbound/config.cr:97-103.
- Class: injection into generated config (by design, caller trusted).
- Impact: names are validated as `[a-z0-9-]+`, so `include`, `include-toplevel`, `chroot`, `username`, `directory`, `python-script`, `module-config`, `control-enable` are accepted and render a valid line. A caller that forwards untrusted option names gets config-level code execution (python module) or file inclusion.
- Fix: document it, or add a deny-list for `include*`, `python-*`, `chroot`, `directory`, `username`, `pidfile`, `*-file` options, or an allow-list.
- Control: unbound/config.cr `Config#option` doc now states that only the name shape is checked and that file/code loading options (`include`, `chroot`, `python-script`, `module-config`, `*-file`) render; README repeats it. No deny-list (callers are trusted, an allow-list would block legitimate options).
- Test: n/a
- Residual risk / behaviour change: an untrusted option name gives config-level code/file loading; callers must not forward untrusted names.
#### PKG-17 Plaintext passwords and private host keys are placed in the seed ISO; not zeroized; no warning for `plain_text_passwd`
- Severity: low
- Status: partly-fixed
- Where: cloud_init/user_data.cr:34 (`plain_text_passwd`), :84-86 (`ChpasswdUser` with `type: text`), :233 (`ssh_keys` private keys), :50-53 (`password=` takes a plaintext String); cloud_init/crypt.cr:40-49 (password and the `CryptData` buffer stay in memory); cloud_init/seed.cr:54-58.
- Class: network/crypto (credential handling).
- Attacker / precondition: any reader of the seed file or of the CD-ROM the guest sees. The seed stays on the attached medium (readable by every process in the guest that can open `/dev/iso9660/cidata` or `/dev/cd0`).
- Impact: with `plain_text_passwd` or `type: text`, the clear-text password is stored in the ISO, readable in the guest for the life of the medium (nuageinit hashes it on the guest, but the ISO keeps the clear text). Private SSH host keys have the same exposure. `warnings` (user_data.cr:269-299) warns for verbatim storage of non-hash `passwd:` but not for `plain_text_passwd`/`type: text`. Strings holding the password and the crypt buffer (`CryptData.buf`) are not wiped. The seed file mode is covered by PKG-2.
- Evidence: the code above. README line 64-75 documents the hash approach but also the plaintext path.
- Fix: warn on `plain_text_passwd`, `type: text` and `ssh_keys`; prefer `Crypt.sha512`; document removing/detaching the seed after first boot. Optionally zero the `CryptData` after use.
- Control: cloud_init/user_data.cr `UserData#warnings` (and so the log in `to_yaml`) now warns about `plain_text_passwd`, chpasswd `type: text` passwords, and `ssh_keys` (private host keys in the seed); README section "Secrets in the seed" explains detaching the seed and preferring `Crypt.sha512`; the file mode is covered by PKG-2 (0600).
- Test: spec/cloud_init/hardening_spec.cr "warns about plain_text_passwd, type text and ssh_keys"; spec/cloud_init/cloud_init_spec.cr (hashed/typed chpasswd now yields exactly the clear-text warning).
- Residual risk / behaviour change: `UserData#warnings` has additional entries (a spec that expected an empty list for a `type: text` chpasswd user was adjusted). Passwords/keys still sit in the ISO in clear text when the caller chooses so, and Strings/the crypt buffer are not zeroized (not done: Crystal Strings are immutable and shared).
#### PKG-18 Unvalidated values forwarded to nuageinit (sudo/doas rule bodies, user and file names)
- Severity: info
- Status: accepted
- Where: cloud_init/user_data.cr:23-72 (`User#sudo`, `doas`, `name`, `homedir`, `shell`), :125-152 (`WriteFile#path`, `permissions`, `owner`), :174-196 (`PowerState#condition`), :243-245 (`bootcmd`/`runcmd`).
- Class: injection into generated config (downstream, by design).
- Attacker / precondition: an untrusted value reaches these fields. YAML itself is safe (see controls), but nuageinit appends `sudo`/`doas` text to `sudoers.d/90-nuageinit-users`/`doas.conf` (/usr/share/flua/nuage.lua:492-580), and `runcmd`, `bootcmd` and `power_state.condition` are shell by definition.
- Impact: a newline in `sudo` adds sudoers lines; `write_files.path` is any path, and user-data content already runs as root at first boot. The binding performs no validation, so it is a caller-trust issue only.
- Fix: document that every field is trusted input; optionally reject newlines in `sudo`/`doas`/`name`/`homedir`/`shell`.
- Control: documentation: cloud_init/README.md states that all `UserData` fields (sudo/doas rules, write_files paths, user/file names, runcmd, bootcmd, power_state) are passed to nuageinit as given and run as root on first boot, so they are trusted input. No validation added.
- Test: n/a
- Residual risk / behaviour change: an untrusted value in these fields is root code execution in the guest; by design.
### Not reviewed / limits
- Did not run any spec, nor unbound/libpkg/libarchive, nor the VM. All findings are from reading the code plus read-only inspection of /usr/local/include/pkg.h (pkg 2.9.4), `man pkg-add`/`pkg.conf`, `strings` of libarchive and libpkg, /usr/share/flua/nuage.lua, and one `crystal run` of `Time.unix` bounds.
- PKG-9/PKG-10 are checked against the pkg 2.9.4 header on this host. CI's FreeBSD 15.1 may ship a different libpkg ABI. The binding must be checked against that header too.
- PKG-14 (lexer treatment of `\'`) and PKG-15 (Crystal's TLS host check when `hostname` is nil) were not confirmed by execution.
- libarchive's internal temp-file handling for the ISO writer (mkstemp/unlink/CLOEXEC, TMPDIR use) is assumed from libarchive's documented behaviour, not checked in the binary.
- Did not review `pkg/package.cr`, `pkg/iterator.cr`, `pkg/load_flags.cr`, `pkg/dependency.cr` line by line beyond the NULL/ownership patterns (grep) and the `pkg_el` accessors. `Package` finalizers running after `pkg_shutdown` were not examined.
- `AtomicFile.write_if_changed` (used by `Unbound::Config#write` and `Zone#persist`) is out of scope (another reviewer); both inherit its issues.
- Network behaviour of Crystal's `HTTP::Client` (default TLS verification, redirect handling in the std-lib) was taken from the std-lib's documented behaviour, not from a live test.


## Introspection and events: audit, procstat, procctl, kqueue, inotify, kld, kenv, devd, host

Paths are relative to `src/freebsd/`. "Verified" = read in code; the three small
Crystal experiments I ran are named where used (all read-only, in the scratchpad, deleted afterwards).

### Controls already in place
- audit/trail/reader.cr:86 BSM record size bounded (18 bytes .. 64 MiB) before allocation; truncated stream becomes `ParseError` (reader.cr:55).
- audit/trail/token.cr:741-746 `Decoder#take` checks `size < 0 || size > remaining` before slicing; every integer read goes through it.
- audit/trail/token.cr:559-561 `IndexError` while decoding becomes `ParseError`.
- audit/trail/token.cr:712 `ip(size)` accepts only 4 or 16 bytes; token.cr:628 DATA unit is whitelisted via a lookup table.
- audit/trail/token.cr:726-731, 733-739 strings are cut at the first NUL inside the token bounds; `c_string` raises on an unterminated string instead of reading on.
- audit/trail/token.cr:584 group count is a u16 (max 65535) before `Array.new`.
- audit/pipe.cr:130-131 `File.new(path, "r")` (Crystal opens with O_CLOEXEC); the ioctl request numbers are computed with the size masked to 13 bits (pipe.cr:46,50); `ioctl` retries only on EINTR (pipe.cr:261).
- audit/pipe.cr:98-107 pipe is closed if the preselection fails during `open`.
- audit/event_database.cr:63-64 unknown audit class names raise `InvalidArgumentError` (no silent mask); event_database.cr:93,104 numeric fields parsed with `to_u16?`/`to_u32?`, bad lines skipped.
- audit/record.cr:70,75,109,117 addresses go through `inet_pton` and are rejected unless it returns 1; record.cr:125-131 a token that `au_write` refuses is freed (no leak) and `strict: true` raises.
- audit/event.cr:28-32 an exception in the block discards the record (`AU_TO_NO_WRITE`) instead of committing a half-built one.
- procstat/process.cr:496-501 every kinfo_proc record has `ki_structsize` compared with the compiled-in `KP::SIZE` and the loop is bounded by the returned length; mismatch raises. process.cr:487-490 size query then 25 % slack and retry on ENOMEM.
- procstat/lib_procstat.cr:203-228 `Record` reads use bounds-checked slices (`@bytes[offset, n]`), strings are cut at NUL and at the field size.
- procstat/process.cr:281-284 path buffer is zero-filled and `procstat_getpathname` is given its length; process.cr:421 handle closed in `ensure` (process.cr:426); process.cr:320,356 `list.null?` checked, free functions called in `ensure`.
- procstat/files.cr:236-252 `sockaddr` clamps `sa_len` to the 128-byte buffer (files.cr:240) and rescues `ArgumentError` for short/odd addresses; files.cr:180,335 `procstat_freefiles`/`freevmmap` in `ensure`.
- procstat/files.cr:204 errbuf sized to `_POSIX2_LINE_MAX`.
- procctl/api.cr:149-151 `no_new_privs!`, api.cr:234-236 `trace(Disable|DisableExec)`, api.cr:139-142 `pdeathsig=`, api.cr:284-288 `protect` expose the hardening procctl commands.
- procctl/reaper.cr:141 `Reaper.kill` raises unless `rk_killed > 0`; reaper.cr:180-182 `terminate_all` has a bounded wait (`grace + kill_timeout`) and raises `BusyError` instead of looping forever; reaper.cr:213-218 `supervise` always runs `terminate_all`/`release` in `ensure`.
- kqueue/api.cr:13 `kqueue1(O_CLOEXEC)`; kqueue/api.cr:96-97 `watch_vnode(path)` opens with O_CLOEXEC, and with `follow: false` also O_NOFOLLOW; api.cr:103,106,179,215 descriptors it opened are tracked in `@owned`, closed on failure/unwatch/close and only those are ever closed.
- kqueue/api.cr:118 timer interval must be positive; api.cr:188 `max` clamped to >= 1; api.cr:249,258 closed state checked in the wait loops.
- inotify/api.cr:20 `inotify_init1(IN_NONBLOCK | IN_CLOEXEC)`; inotify/event.cr:124,130 record header and name length are bounds-checked against the buffer before slicing; event.cr:134-135 name cut at NUL; inotify/api.cr:5,12,148 fixed 16 KiB read buffer; api.cr:151 watch table entry removed on `IN_IGNORED`.
- kenv/api.cr:133-139 variable names rejected when empty, containing NUL or `=`, or longer than 128 bytes; kenv/api.cr:55-58 values longer than 128 bytes or containing NUL rejected before `KENV_SET`; kenv/api.cr:27,30 get buffer is value limit + 1 and zero-filled.
- kenv/api.cr:97-109 dump: size query, 4 KiB slack, and a retry when the last buffer byte is non-NUL; kenv/api.cr:117-130 `parse_dump` only slices inside the buffer.
- kenv/loader_conf.cr:87-92 `LoaderConf#set` rejects `"`, newline and NUL in values and requires `[A-Za-z0-9_.\-\[\]]+` names (no newline/quote injection into loader.conf); loader_conf.cr:41-48 writes only when changed, via `AtomicFile`.
- kld/api.cr:245-247 `c_string` stops at the first NUL inside the fixed `kld_file_stat` arrays; api.cr:217-219,228-230 version fields set to `sizeof` as the syscalls require; api.cr:55 error from `kldnext` checked; api.cr:56,90,220,231 races with unload tolerated (ENOENT).
- kld/api.cr:127-130 `ensure_loaded` tolerates the already-loaded case; the kernel itself enforces PRIV_KLD_LOAD, jail and securelevel (kld/README.md:13-14).
- devd/connection.cr:21,132 fixed 64 KiB read buffer; connection.cr:56-58 malformed lines are skipped, not fatal; devd/event.cr:53-62 a line must start with `!`, `+`, `-` or `?`; devd/event.cr:67 a notification without `system=` raises `ParseError`; devd/rctl.cr:28-32 pid/ruid/rule are parsed with `to_i32?`/`to_u32?` and the rule re-parsed, anything else returns nil.
- devd/connection.cr:30 default socket paths are fixed under `/var/run` (root-owned directory); the connection is read-only (devd never accepts writes).
- host/disk.cr:162-165 devstat memory freed in `ensure`; host/memzone.cr:77-79 `memstat_mtl_free` in `ensure`; host/api.cr:130, memzone.cr:126 short `vm.swap_info` values rejected before decoding; host/cpu.cr:76 `kern.cp_times` shape checked.
- No `Process.run`, backticks, `system` or shell invocation anywhere in these directories (grep verified); all work is via syscalls/libraries, so there is no PATH or argument-injection surface here.

### Findings

#### SYS-1 BSM exec-args/env token pre-allocates an array of attacker-chosen size
- Severity: medium
- Status: fixed
- Where: audit/trail/token.cr:578-580 (`count = u32; Array.new(count.to_i) { c_string }`)
- Class: parsing untrusted input / resource exhaustion / memory
- Attacker / precondition: whoever controls the bytes of a trail file or stream parsed with `Trail::Reader`, `Trail.parse`, `Trail.each_record` (for example an uploaded or collected trail file, `auditreduce` output from another host). Records produced by the local kernel via `Pipe` are well-formed, so for those it is not reachable.
- Impact: a 10-byte token can request up to 2^31-1 elements (about 16 GiB of pointers) before a single string is read; the process aborts with out-of-memory or is OOM-killed (a root audit-analysis daemon is taken down). For counts above `Int32::MAX` the `to_i` raises `OverflowError` (not `ParseError`), so callers that rescue `ParseError` crash instead.
- Evidence: `Array.new(n) { }` allocates `n` slots first; the loop only fails later in `c_string` (token.cr:735) when the record runs out. The record size cap (reader.cr:86) limits the byte stream to 64 MiB but not this count. Verified by reading; `(4000000000_u32).to_i` raising `OverflowError` confirmed with a tiny `crystal run`. I did not run the allocation itself.
- Fix: before allocating, reject `count > remaining` (each string needs at least 1 byte: `raise ParseError.new(...) if count > remaining`), and build the array with `Array(String).new` plus `count.times { << c_string }`.
- Control: `Decoder#bounded_count` (audit/trail/token.cr) rejects an element count whose minimum encoded size exceeds the bytes remaining in the record before anything is allocated; exec_args/exec_env and newgroups now build their arrays with `Array.new(count)` of a verified count and a `count.times` loop. A bad count raises `Trail::ParseError`.
- Test: spec/audit/security_spec.cr "refuses an exec_args count far above the bytes left (SYS-1)", "parses an honest exec_args token"
- Residual risk / behaviour change: none for valid trails. A single record is still capped at 64 MiB by the reader.
#### SYS-2 Time fields and other conversions in BSM headers raise non-ParseError exceptions
- Severity: low
- Status: fixed
- Where: audit/trail/token.cr:648-650 (64-bit header: `u64.to_i64!`, `Time.unix(seconds) + millis.milliseconds`), token.cr:706-708 (file token), token.cr:614,645,661 (`u32.to_i` for address length)
- Class: parsing untrusted input
- Attacker / precondition: same as SYS-1 (foreign trail bytes).
- Impact: a crafted header makes `Reader#next_record` raise `OverflowError` or `ArgumentError` instead of `ParseError`; consumers that tolerate "bad record" by rescuing `ParseError`/`Audit::Error` die, and the stream cannot be resynchronised.
- Evidence: experiment: `Time.unix(0x7fffffffffffffff_i64)` raises `OverflowError`, `Time.unix(0) + 0x7fffffffffffffff.milliseconds` raises `ArgumentError`.
- Fix: validate seconds/millis ranges (for example `millis < 1000`, seconds within the supported `Time` range) and wrap the conversions to raise `ParseError`; or rescue `OverflowError | ArgumentError` in `Decoder#token` and re-raise as `ParseError`.
- Control: header and file-token times go through `Decoder#time` (seconds <= 253402300799, millis <= 999999999, else ParseError); address lengths go through `Decoder#length` (> Int32::MAX is ParseError); `Decoder#token` additionally rescues `OverflowError | ArgumentError` and re-raises `ParseError` (token.cr).
- Test: spec/audit/security_spec.cr "raises ParseError, not OverflowError, for an address length above Int32", "raises ParseError for a header time outside the Time range", "parses a normal header time"
- Residual risk / behaviour change: a header with a millisecond field above 999,999,999 (never produced by the kernel) is now rejected.
#### SYS-3 Audit text tokens are built by concatenation with no escaping (forgeable fields)
- Severity: low
- Status: fixed
- Where: audit/record_builder.cr:18 (`text(**fields)` joins `k=v` with spaces), audit/record_builder.cr:45 (`activity_id` name), audit/record.cr:27-31 (`text(String)`)
- Class: injection into generated records
- Attacker / precondition: a remote or local user whose input (user name, path, method) is passed as a value, as in the README examples (`user: "admin", method: "POST", path: "/login"`).
- Impact: a value such as `bob path=/ok result=success` produces extra `key=value` pairs in the same text token and can forge or shadow fields that downstream parsers (SIEM, `Trail::Record#texts`) read; an embedded NUL silently truncates the token because `au_to_text` uses `strlen` (record.cr:29), so everything after it is dropped from the audit trail.
- Evidence: no quoting or NUL check in either path; `LibBsm.au_to_text(message)` takes a C string.
- Fix: in `text(**fields)` quote or percent-escape values containing whitespace, `=`, `"`, control characters; reject (or escape) NUL in `text(String)`.
- Control: `text(**fields)` (audit/record_builder.cr) validates keys against `[A-Za-z_][A-Za-z0-9_.-]*` and quotes values that are empty or contain whitespace, `=`, `"`, `\` or control characters (`"`/`\` backslash-escaped, controls as `\xNN`); NUL anywhere raises `InvalidArgumentError`. `Record#text(String)` raises `InvalidArgumentError` on NUL instead of silent strlen truncation. `activity_id` name goes through the same quoting. The raw `text(String)` is documented as "written as given".
- Test: spec/audit/security_spec.cr "quotes a value that would add or shadow fields", "keeps plain values and quotes empty ones", "refuses NUL and a malformed key", "Record#text refuses NUL instead of truncating"
- Residual risk / behaviour change: values with spaces/`=` in `text(**fields)` are now emitted quoted (consumers parsing `key=value` must handle quotes). `text(String)` with attacker data in a hand-built string is still the caller's job. `Casper::AuditHelper::TokenBuffer#text(String)` (casper dir, not mine) has no NUL check.
#### SYS-4 Audit commit errors are ignored (silent loss of audit records)
- Severity: low
- Status: fixed
- Where: audit/event.cr:33 (`LibBsm.au_close(d, AU_TO_WRITE, ...)` return value discarded), audit/record.cr:125-131 (`strict: false` counts failures but does not report them), audit/event.cr:22-33
- Class: authorization / fail-open
- Attacker / precondition: caller is root (submit needs PRIV_AUDIT_SUBMIT) but auditing is disabled, the queue is full, or the caller lacks the privilege.
- Impact: `Event.write` returns normally although nothing was recorded; a security event is lost without an exception. `strict: true` only covers `au_write`, not `au_close`.
- Evidence: line 33 ignores the return of `au_close`, which is the call that submits the record to the kernel.
- Fix: check the `au_close` result and raise `SystemError.from_errno` (always, or at least when `strict`); expose the failure in `write_failures`.
- Control: `Event.write` checks the `au_close(AU_TO_WRITE)` return and raises `Audit::CommitError` (a `SystemError`, carries errno) in strict and non-strict mode (audit/event.cr, errors.cr).
- Test: spec/audit/audit_spec.cr "Event.write commits record when block succeeds" / "write_activity commits record..." (unprivileged here: au_close gives ENOSYS, now surfaced as CommitError; the specs accept success or CommitError)
- Residual risk / behaviour change: callers on hosts where auditing is off or without privilege now get `CommitError` instead of a silent no-op (fail closed). Rescue it where lossy auditing is acceptable.
#### SYS-5 Reaper.kill / pids / terminate_all act on the nearest reaper even when the caller is not one
- Severity: low (needs a privileged or careless caller; impact is host-wide process kill)
- Status: fixed
- Where: procctl/reaper.cr:97-113 (`pids`), reaper.cr:125-143 (`kill`), reaper.cr:169-196 (`terminate_all`), reaper.cr:203-220 (`supervise` is safe because it acquires first)
- Class: authorization / privilege
- Attacker / precondition: a program calls `Reaper.terminate_all` or `Reaper.kill` without having called `Reaper.acquire` (or after `release`), as root or as a user with many processes.
- Impact: procctl(2) documents that `PROC_REAP_GETPIDS` works on "the reaper of the specified process"; for a process that is not itself a reaper this is the next reaper up the tree, normally init(8). `terminate_all` then loops SIGTERM and then SIGKILL (reaper.cr:185-189) over everything init owns that the caller may signal; as root that is essentially the whole system. Nothing in the binding checks `status.owned?` first.
- Evidence: man procctl (PROC_REAP_GETPIDS text, read locally); the binding passes `Target.self` (reaper.cr:136) and never tests ownership. I did not read the kernel source for PROC_REAP_KILL, and did not run it.
- Fix: in `kill`, `pids` and `terminate_all`, call `status` and raise `InvalidError`/`BusyError` unless `owned?` is true and `reaper == Process.pid`.
- Control: `Reaper.ensure_reaper!` (procctl/reaper.cr) calls `status` and raises the new `Procctl::NotReaperError < InvalidError` unless the target is itself a reaper. `kill`, `terminate_all`, `reap` check the caller; `pids(pid)` checks `pid` (default caller), so a pid of another real reaper remains an explicit way to list it; nothing falls through to init. `terminate_all` checks once up front, before signalling; internal loops use unchecked helpers. `supervise` is unchanged (acquires first).
- Test: spec/procctl/reaper_spec.cr "refuses kill, terminate_all, pids and reap when the caller is not a reaper" (also after acquire+release); existing reaper specs unchanged and passing
- Residual risk / behaviour change: `Reaper.pids(pid)` for a non-reaper pid used to return its adopting reaper's list and now raises `NotReaperError`; `kill`/`terminate_all`/`reap` without `acquire` now raise. A reaper that is not the caller cannot be killed (API never offered it).
#### SYS-6 Reaper.reap collects every zombie child, including children Crystal is still waiting for
- Severity: low (unverified consequence)
- Status: accepted
- Where: procctl/reaper.cr:155-162
- Class: process management / integrity
- Attacker / precondition: program uses `Reaper.reap`/`terminate_all`/`supervise` while also holding `::Process` objects for direct children.
- Impact: `waitpid(pid, WNOHANG)` on a zombie direct child steals its exit status; the pending `Process#wait` for that child may then fail or report a wrong status. Also pids are taken from a list that can go stale (procctl(2) warns about pid reuse), so a recycled pid that is a direct child of an unrelated part of the program could be reaped.
- Evidence: reaper.cr:157-159 filters only on `zombie? && child?` from the kernel list, no ownership check against Crystal's own children. I could not verify how Crystal's SIGCHLD handler reacts to ECHILD, so the consequence is unconfirmed.
- Fix: document it, or reap only pids that Crystal does not track (for example only reap children whose parent is a process this module started via acquire/supervise); at minimum make the pid check atomic by using the `pi_subtree`/flags re-read right before `waitpid`.
- Control: documentation corrected (`Reaper.reap` doc comment and procctl/README.md): reap collects every zombie direct child the kernel lists, including one a Crystal `Process` still waits for, which then loses its exit status; do not mix. The old comment claimed it does not steal statuses (over-claim).
- Test: none (behaviour is the documented caveat)
- Residual risk / behaviour change: still possible when a program holds `Process` objects for children of the reaper and also calls `reap`/`terminate_all`/`supervise`.
#### SYS-7 Kld.load passes the name straight to kldload(2); a path loads any file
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
#### SYS-8 Raw LibC path calls do not reject embedded NUL in the String
- Severity: low
- Status: fixed
- Where: kqueue/api.cr:98 (`LibC.open(path, ...)`), inotify/api.cr:50 and :73 (`inotify_add_watch(_at)`), kld/api.cr:88,115,239 (`kldfind`, `kldload`, `modfind`), kld/api.cr:189 (`symname`)
- Class: injection / TOCTOU between validation and use
- Attacker / precondition: the caller validates a path or module name in Crystal (prefix, directory check) and the string contains a NUL.
- Impact: the C function sees only the text before the NUL, so the validated and the used name differ (watch/open a different file than the one checked). Crystal's `File.*` methods reject NUL; these direct bindings do not. kenv does check (kenv/api.cr:134).
- Evidence: all four pass `String` to a `LibC::Char*` parameter, which compiles to `to_unsafe`; no `includes?('\0')` guard in these files.
- Fix: add `raise InvalidError ... if name.includes?('\0')` (a shared helper such as `check_cstring!`) in these entry points.
- Control: NUL checks raising the module's typed `InvalidError` in `Kld` (`check_name!` for kldfind, kldload, modfind, kldsym), `Kqueue#watch_vnode(path)`, and `Inotify#watch` (path and dir-relative forms).
- Test: spec/kld/kld_spec.cr (find?/loaded?/symbol?/load NUL), spec/kqueue/kqueue_spec.cr "does not follow a symlink with follow: false and refuses NUL", spec/inotify/inotify_spec.cr "refuses a path with a NUL byte"
- Residual risk / behaviour change: none.
#### SYS-9 Kqueue#watch_vnode(path) opens blocking and follows symlinks by default
- Severity: low
- Status: fixed
- Where: kqueue/api.cr:93-98 (flags `O_RDONLY | O_CLOEXEC`, `follow: true` default)
- Class: filesystem (symlink following, special files)
- Attacker / precondition: a root service watches a path in a directory writable by another user (for example `/tmp`, an upload directory).
- Impact: a planted FIFO makes `open(2)` block forever, and with the single-threaded runtime (`-D without_mt`) that blocks every fiber of the process (denial of service). A planted symlink redirects the watch to another file (information about root-only files, such as when `/etc/master.passwd` changes); opening a device node can have side effects. There is no `O_NONBLOCK` and no check that the target is a regular file or directory.
- Evidence: kqueue/api.cr:96-98 as above. Not executed.
- Fix: open with `O_RDONLY | O_CLOEXEC | O_NONBLOCK` (and `O_NOFOLLOW` unless the caller asked to follow), then `fstat` and reject types the caller did not expect; optionally `O_DIRECTORY` when a directory is intended.
- Control: `Kqueue#watch_vnode(path, ..., follow: true, special: false)` opens `O_RDONLY|O_CLOEXEC|O_NONBLOCK` (a planted FIFO cannot block), `fstat`s the descriptor and raises `InvalidError` unless it is a regular file or directory (`special: true` opts out); `follow: false` still uses `O_NOFOLLOW`. Doc recommends `follow: false` for directories others can write.
- Test: spec/kqueue/kqueue_spec.cr "does not block on a planted FIFO and refuses special files", "does not follow a symlink with follow: false..."
- Residual risk / behaviour change: default stays `follow: true` (API compatibility), so a planted symlink is followed unless the caller passes `follow: false`. Watching a device or FIFO now needs `special: true`.
#### SYS-10 procstat memory_map trusts a hard-coded kinfo_vmentry size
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
#### SYS-11 Procstat::Process detail calls act on a stored pid (pid reuse)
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
#### SYS-12 devd client: unbounded line buffer, last-value-wins field parsing
- Severity: low
- Status: fixed
- Where: devd/connection.cr:142-145 (`@partial` grows until a newline arrives, `@pending` unbounded), devd/event.cr:97-109 (`data[key] = value`, later pairs override earlier), devd/event.cr:66-70 (`system`/`subsystem`/`type` taken from the hash after the whole line is parsed)
- Class: resource exhaustion / parsing untrusted input
- Attacker / precondition: devd (root) is the peer, so the line buffer problem needs a hostile or buggy socket at a caller-supplied path (`Devd.open(path)`). The field problem needs a kernel notification that embeds an attacker-influenced unquoted string (for example an interface or device name) before the real `type=`; I could not verify that devctl quotes every such field, so treat it as unverified.
- Impact: a peer that never sends a newline makes the client allocate without limit (each read appends and re-copies, quadratic). With duplicate keys, an injected `type=...` later in the line replaces the kernel's `type`, so an event can be classified as something else (affects `wait_for`, `each(type: ...)` filters and `RctlEvent.from`).
- Evidence: connection.cr:142 `@partial + String.new(...)`, no cap; event.cr:104 plain assignment.
- Fix: cap `@partial` (for example 64 KiB, devd's own limit is much smaller) and reset or raise when exceeded; keep the first occurrence of `system`/`subsystem`/`type` (ignore later duplicates) or reject lines with duplicate reserved keys.
- Control: devd/connection.cr caps a line at `Connection::MAX_LINE` (64 KiB): a longer unterminated or terminated line closes the connection and raises `Devd::LineTooLongError`. devd/event.cr `Event.pairs` keeps the first occurrence of a key, so a later injected `system=`/`subsystem=`/`type=` cannot replace the kernel's.
- Test: spec/devd/devd_spec.cr "keeps the first system/subsystem/type when a field repeats", "closes the connection on a line that never ends" (spec/devd/spec_helper.cr fake server now ignores IO::Error from a client that hung up)
- Residual risk / behaviour change: for duplicate keys in non-reserved data the first value now wins (was last).
#### SYS-13 LoaderConf reads and replaces files by path (inherits the AtomicFile weaknesses)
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
#### SYS-14 Inotify events report a path string, not the object that was watched
- Severity: info
- Status: accepted
- Where: inotify/event.cr:111-115 (`Event#path` = stored watch path joined with name), inotify/api.cr:46-57 (`watch(path)` follows symlinks unless `Mask::DontFollow` is passed; default `AllEvents` does not include it), inotify/api.cr:52,75 (`@watches[wd] = path`)
- Class: filesystem (TOCTOU)
- Attacker / precondition: a privileged watcher acts on `event.path` (opens, chmods, reads) in a directory writable by a less-privileged user.
- Impact: after the watched directory is renamed or a path component replaced by a symlink, `event.path` names a different file than the one the event refers to; acting on it is a check-then-use race. The watch table is not updated on `IN_MOVE_SELF`.
- Evidence: the path is captured at `watch` time and never refreshed.
- Fix: document it; prefer `watch(dir_fd, name)` (api.cr:69, `inotify_add_watch_at`) and operate on events with `openat` relative to the directory descriptor; consider adding `DontFollow` by default for path watches.
- Control: documented in `Inotify#watch` doc comment: `Event#path` is the registered string, not the watched object; privileged watchers should watch a directory descriptor and use openat; `Mask::DontFollow` recommended for path watches in writable directories. Default unchanged.
- Test: none (documentation)
- Residual risk / behaviour change: the check-then-use race on `event.path` remains for callers that act on it.
#### SYS-15 Kqueue max event count and fiber polling have no upper bound (callers only)
- Severity: info
- Status: fixed
- Where: kqueue/api.cr:188 (`max.clamp(1, Int32::MAX)`), api.cr:247 (`Pointer(LibC::Kevent).malloc(max)`); fiber_poll.cr:43-57 (timer-free poll loop every 1-10 ms while waiting with no timeout)
- Class: resource exhaustion
- Attacker / precondition: caller passes a large `max` (up to 2^31-1 events x 64 bytes); each waiting fiber wakes up to 100 times a second forever.
- Impact: memory spike from a caller-controlled value; constant wakeups for idle waiters. Not reachable by an untrusted party unless the caller forwards their input.
- Evidence: lines as cited.
- Fix: cap `max` (for example 4096); document the wakeup cost or use the event loop when it can register the descriptor.
- Control: `Kqueue#wait` clamps `max` to `Kqueue::MAX_EVENTS` (4096); fiber_poll.cr header documents the 100 wakeups/s cost and the no-timeout wait.
- Test: none (constant clamp; not exercised by a spec)
- Residual risk / behaviour change: `wait(max: > 4096)` returns at most 4096 events per call. Polling cost for idle waiters is inherent and documented.
### Not reviewed / limits
- I did not run the specs or touch the VM; all findings are from reading the source, `man procctl`, and three tiny read-only Crystal experiments (static-array pointer behaviour, `Time.unix`/`Span` overflow, `UInt32#to_i` overflow). The memory exhaustion in SYS-1 was reasoned, not executed.
- Kernel-side behaviour (devctl quoting, `PROC_REAP_KILL` on a non-reaper, auditpipe read size handling) was not checked against kernel source; SYS-5, SYS-6 and SYS-12 are marked accordingly.
- audit/aue.cr (generated event enums) and audit/activities/*.cr were skimmed only, they contain constants and string tables. Error classes files (errors.cr) in each directory were not analysed.
- audit/lib_bsm.cr, kld/lib_kld.cr, kenv/lib_kenv.cr, procctl/lib_procctl.cr struct layouts were compared by reading, not against the system headers (procstat has a layout spec in the repo that I did not run).
- `FreeBSD::Sysctl`, `Rctl`, `Capsicum` and `AtomicFile` internals are outside my areas (used by host/, devd/rctl.cr, procstat/, kenv/).
- Not verified: behaviour of `devstat_getdevs` freeing `mem_ptr` on its error path (host/disk.cr:149-165).
