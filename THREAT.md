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
| Service clients | the service process | whoever can reach a service's socket or edge (a sandboxed worker, another uid): it may send any command, flood, hold sessions open and probe errors; it must get nothing the service's allow-lists do not grant |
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
9. **Risky work runs in service processes with an nvlist-only API** (`src/freebsd/services/`, the libcasper model).
   A service is a privsep service: it speaks pure libnv nvlist messages (a C client using libnv can talk to it),
   starts with every allow-list empty (deny everything), takes files only as descriptors it was given, and
   narrows its limits but never widens them. Where its work allows it, the process runs in Capsicum capability
   mode; the few that must exec, open `/dev/zfs` or reach the network run without `cap_enter` (`sandbox false`)
   and say so loudly. A daemon checks the peer's uid/gid before the handshake, and per-edge state is rolled
   back when the client goes away. See [Service processes](#service-processes).
10. **Every control has a test that runs the attack.** Each finding's `Test` line names the spec. Specs
   that need root, a pool or a live kernel are marked, and are the first place to look after a kernel
   upgrade.

### Residual risks

Partly fixed or accepted findings; the reason is in the module file that holds the finding.

| ID | Severity | Status | Details | What remains |
|---|---|---|---|---|
| JAIL-2 | medium | partly-fixed | [oci](src/freebsd/oci/THREAT.md) | the final `nmount(2)` still resolves its path by name, so there is a small window between the guard and the mount (not atomic). Needs an attacker who can write into the rootfs or a shared volume concurrently. A nested destination below a read-only volume th... |
| JAIL-5 | medium | partly-fixed | [jail](src/freebsd/jail/THREAT.md) | `/dev/vmmctl`, which libvmmapi may open internally, is not reachable from Crystal and is not marked; a bhyve started with `Process.new` still inherits any other non-CLOEXEC descriptor of the parent (Crystal cannot close others). In `fork` mode the in-jail C... |
| CORE-10 | low | partly-fixed | [users](src/freebsd/users/THREAT.md) | Unreadable skeleton files and symlink loops do not fail the copy (SkelCopy skips what it cannot open or that is a symlink), so they show a clean home rather than a rollback; the failing hostile skeleton is nesting beyond MAX_DEPTH or an I/O error. Parent di... |
| FS-5 | low | partly-fixed | [zfs](src/freebsd/zfs/THREAT.md) | a device that is a consumer of a GEOM provider with an unrelated name (member of `mirror/gm0`, a gstripe, a geli provider under a different name) is not detected; no GEOM topology (kern.geom.confxml) is parsed. Mounts and swap are a racy snapshot (TOCTOU). ... |
| FS-6 | low | partly-fixed | [devfs](src/freebsd/devfs/THREAT.md) | the empty window between clear and add remains (the kernel has no swap call); callers should define rulesets before the jails using them start. `replace` can now raise `RestoreError` (a subclass of `Devfs::Error`). |
| NET-3 | low | partly-fixed | [nvlist](src/freebsd/nvlist/THREAT.md) | Crystal Strings cannot be wiped reliably. The substrings the parser cuts from the config text, `to_base64` strings and any String the caller passed (`private_key("...")`) stay on the heap until GC reuse; `Settings.load` only zeroes the original file text. A... |
| SBX-11 | low | partly-fixed | [privsep](src/freebsd/privsep/THREAT.md) | still unwipeable: Crystal Strings, bytes a File had already buffered before `Secret.read` (pass a fresh IO), libnv's internal unpacked nvlist (`nvlist_destroy` frees without zeroing), the nvlist Builder's own internal copy in `Codec.encode`, and payloads wi... |
| SYS-6 | low | accepted | [procctl](src/freebsd/procctl/THREAT.md) | still possible when a program holds `Process` objects for children of the reaper and also calls `reap`/`terminate_all`/`supervise`. |
| FS-13 | info | partly-fixed | [zfs](src/freebsd/zfs/THREAT.md) | in multi-threaded builds an unclosed handle leaks until process exit. |
| JAIL-16 | info | accepted | [jail](src/freebsd/jail/THREAT.md) | jid reuse needs a wraparound; descriptor handles (`Jail.open`) remain the recommended long-lived form. |
| PF-10 | info | partly-fixed | [sysctl](src/freebsd/sysctl/THREAT.md) | any writable OID can still be set by a root caller. The NUL terminator is new on the wire for string OIDs; the root specs for string OIDs run in CI as root on FreeBSD 15.2 and pass (since 15.1.43). |
| PKG-18 | info | accepted | [cloud_init](src/freebsd/cloud_init/THREAT.md) | an untrusted value in these fields is root code execution in the guest; by design. |
| SBX-16 | info | partly-fixed | this file | `:mmap_x` alone now also grants mmap and seek (as the C macro does). A compromised body can still log under any ident/facility through `Service::Syslog` (no limit API in libcap_syslog) and helper exception messages still reach the client verbatim (documente... |
| SYS-14 | info | accepted | [inotify](src/freebsd/inotify/THREAT.md) | the check-then-use race on `event.path` remains for callers that act on it. |

## Summary

1 high, 28 medium, 61 low, 25 info (115 findings). Status: 99 fixed, 10 partly-fixed, 4 accepted, 2 not-applicable.

Each module keeps its own findings and controls next to its README; this file keeps the threat model, the shared rules above, and what spans modules.

### Modules

| Module | Findings | Controls listed |
|---|---|---|
| [acl](src/freebsd/acl/THREAT.md) | 1 info | 4 |
| [archive](src/freebsd/archive/THREAT.md) | 1 medium, 1 low, 1 info | 6 |
| [audit](src/freebsd/audit/THREAT.md) | 1 medium, 3 low | 11 |
| [be](src/freebsd/be/THREAT.md) | 1 low | 6 |
| [bhyve](src/freebsd/bhyve/THREAT.md) | 1 medium, 2 low | 4 |
| [capsicum](src/freebsd/capsicum/THREAT.md) | 1 low | 6 |
| [casper](src/freebsd/casper/THREAT.md) | 5 medium, 2 low | 3 |
| [cloud_init](src/freebsd/cloud_init/THREAT.md) | 1 high, 1 medium, 2 low, 1 info | 5 |
| [cpuset](src/freebsd/cpuset/THREAT.md) | 1 medium | 2 |
| [devd](src/freebsd/devd/THREAT.md) | 1 low | 2 |
| [devfs](src/freebsd/devfs/THREAT.md) | 1 low | 7 |
| [dummynet](src/freebsd/dummynet/THREAT.md) | 2 info | 8 |
| [ext_attr](src/freebsd/ext_attr/THREAT.md) | none of its own | 1 |
| [file_flags](src/freebsd/file_flags/THREAT.md) | none of its own | 2 |
| [fstab](src/freebsd/fstab/THREAT.md) | 2 low | 4 |
| [host](src/freebsd/host/THREAT.md) | none of its own | 1 |
| [inotify](src/freebsd/inotify/THREAT.md) | 1 info | 1 |
| [jail](src/freebsd/jail/THREAT.md) | 2 medium, 2 low, 1 info | 9 |
| [kenv](src/freebsd/kenv/THREAT.md) | 1 low | 3 |
| [kld](src/freebsd/kld/THREAT.md) | 1 low | 2 |
| [kqueue](src/freebsd/kqueue/THREAT.md) | 1 low, 1 info | 3 |
| [mac](src/freebsd/mac/THREAT.md) | 1 low | 2 |
| [mount](src/freebsd/mount/THREAT.md) | 1 info | 6 |
| [net](src/freebsd/net/THREAT.md) | 1 medium, 4 low, 5 info | 21 |
| [netgraph](src/freebsd/netgraph/THREAT.md) | 1 low | 6 |
| [nvlist](src/freebsd/nvlist/THREAT.md) | 1 low | 0 |
| [oci](src/freebsd/oci/THREAT.md) | 3 medium, 3 low | 16 |
| [pf](src/freebsd/pf/THREAT.md) | 3 low, 3 info | 18 |
| [pkg](src/freebsd/pkg/THREAT.md) | 2 medium, 2 low, 1 info | 5 |
| [privdrop](src/freebsd/privdrop/THREAT.md) | 2 low | 4 |
| [privsep](src/freebsd/privsep/THREAT.md) | 2 medium, 3 low | 10 |
| [procctl](src/freebsd/procctl/THREAT.md) | 2 low | 2 |
| [procstat](src/freebsd/procstat/THREAT.md) | 2 low | 5 |
| [rc](src/freebsd/rc/THREAT.md) | 2 low | 3 |
| [rctl](src/freebsd/rctl/THREAT.md) | 1 low | 4 |
| [release](src/freebsd/release/THREAT.md) | 3 medium, 1 low, 1 info | 9 |
| [sandbox](src/freebsd/sandbox/THREAT.md) | none of its own | 3 |
| [sysctl](src/freebsd/sysctl/THREAT.md) | 1 info | 5 |
| [unbound](src/freebsd/unbound/THREAT.md) | 2 low, 1 info | 6 |
| [users](src/freebsd/users/THREAT.md) | 1 medium, 3 low | 12 |
| [zfs](src/freebsd/zfs/THREAT.md) | 2 medium, 1 low, 2 info | 17 |

### All findings

| ID | Severity | Status | Where | Finding |
|---|---|---|---|---|
| PKG-1 | high | fixed | [cloud_init](src/freebsd/cloud_init/THREAT.md) | `CloudInit.rearm` follows symlinks inside a mounted (guest-controlled) root |
| CORE-1 | medium | fixed | [users](src/freebsd/users/THREAT.md) | `delete_user(remove_home: true)` can recursively delete outside the home (".." and non-canonical homes, name ".." valid) |
| CORE-2 | medium | fixed | this file | `make_home` and `remove_home` follow symlinks inside an untrusted `root:` prefix (jail or mounted disk escape) |
| CORE-4 | medium | fixed | this file | `AtomicFile.write_if_changed`: symlink/hardlink/metadata handling, no O_EXCL, no fsync, TOCTOU |
| CORE-7 | medium | fixed | [release](src/freebsd/release/THREAT.md) | `release` downloader: unbounded body, https->http redirect downgrade, checksum from same channel, predictable `.part` file, `verify: false` |
| FS-3 | medium | fixed | [zfs](src/freebsd/zfs/THREAT.md) | ZFS.receive mounts what an untrusted send stream says (default `mount: true`), with stream properties applied |
| FS-4 | medium | fixed | [zfs](src/freebsd/zfs/THREAT.md) | Pool.import (and importable) trust pool metadata from disks and mount by default |
| JAIL-1 | medium | fixed | [oci](src/freebsd/oci/THREAT.md) | OCI config.json can grant itself any host privilege (no policy layer) |
| JAIL-2 | medium | partly-fixed | [oci](src/freebsd/oci/THREAT.md) | Mount point symlink check can be bypassed (nested mounts, race); README claim is too strong |
| JAIL-3 | medium | fixed | [oci](src/freebsd/oci/THREAT.md) | OCI create rollback (and id reuse) destroys a foreign jail, its mounts and its rctl rules |
| JAIL-4 | medium | fixed | [cpuset](src/freebsd/cpuset/THREAT.md) | Cpuset list parsing allocates the whole range before validating it (untrusted `cpu.cpus`) |
| JAIL-5 | medium | partly-fixed | [jail](src/freebsd/jail/THREAT.md) | Jailed child (and bhyve) inherit every non-CLOEXEC fd of the parent; libvmmapi's fds are such |
| JAIL-6 | medium | fixed | [jail](src/freebsd/jail/THREAT.md) | Jailed process stays in the caller's session with the caller's controlling terminal (TIOCSTI), host groups and environment |
| JAIL-7 | medium | fixed | [bhyve](src/freebsd/bhyve/THREAT.md) | bhyve VNC password (and other secrets) are placed on the bhyve command line |
| NET-1 | medium | fixed | [net](src/freebsd/net/THREAT.md) | Long-lived privileged sockets are created without CLOEXEC and leak into exec'd children |
| PKG-2 | medium | fixed | [cloud_init](src/freebsd/cloud_init/THREAT.md) | `Seed#write_file` writes secrets through a predictable, follow-symlink temp file with default (world-readable) mode |
| PKG-3 | medium | fixed | [release](src/freebsd/release/THREAT.md) | HTTP downloader follows https -> http redirects, and the checksum travels over the same channel |
| PKG-4 | medium | fixed | [release](src/freebsd/release/THREAT.md) | `.part` file opened with follow-symlink/truncate, resume trusts the existing part; verified file re-opened later (TOCTOU) |
| PKG-6 | medium | fixed | [archive](src/freebsd/archive/THREAT.md) | `archive_read_support_filter_all` enables external-program decompressors (PATH lookup) for untrusted input |
| PKG-9 | medium | fixed | [pkg](src/freebsd/pkg/THREAT.md) | `Pkg::Event::Kind` (`PkgEventT`) does not match pkg.h of the installed libpkg |
| PKG-10 | medium | fixed | [pkg](src/freebsd/pkg/THREAT.md) | `Pkg::Event` payload accessors do not check the kind and several offsets are wrong |
| SBX-1 | medium | fixed | [casper](src/freebsd/casper/THREAT.md) | Audit helper writes caller-supplied identity and event type verbatim |
| SBX-2 | medium | fixed | [casper](src/freebsd/casper/THREAT.md) | Audit helper leaks the `au_open` record descriptor on any handler exception |
| SBX-3 | medium | fixed | [casper](src/freebsd/casper/THREAT.md) | Helper server allocates attacker-chosen sizes (up to 4 GiB per field) |
| SBX-4 | medium | fixed | [casper](src/freebsd/casper/THREAT.md) | Registered helpers inherit the client sockets and process descriptors of later-forked sibling helpers |
| SBX-5 | medium | fixed | [privsep](src/freebsd/privsep/THREAT.md) | A malformed supervisor CONTROL frame kills the supervisor reader instead of trapping (fail open) |
| SBX-6 | medium | fixed | [privsep](src/freebsd/privsep/THREAT.md) | A peer that sends calls but never reads replies makes the server accumulate blocked fibers and buffers without bound |
| SBX-7 | medium | fixed | [casper](src/freebsd/casper/THREAT.md) | Casper services are installed unrestricted unless the caller narrows them (fail-open defaults) |
| SYS-1 | medium | fixed | [audit](src/freebsd/audit/THREAT.md) | BSM exec-args/env token pre-allocates an array of attacker-chosen size |
| CORE-3 | low | fixed | [users](src/freebsd/users/THREAT.md) | skel copy follows symlinks and copies file content; ownership applied after a non-atomic copy |
| CORE-5 | low | fixed | [rc](src/freebsd/rc/THREAT.md) | `RC::Conf.set` etc. accept arbitrary file paths and `..` (path traversal through `file:`/`root:`) |
| CORE-6 | low | fixed | [rc](src/freebsd/rc/THREAT.md) | `RC::Service` reads and trusts script text from the (possibly untrusted) root to decide enablement; executes root-controlled scripts on the host when `root:` is used without jail |
| CORE-8 | low | fixed | [cloud_init](src/freebsd/cloud_init/THREAT.md) | cloud-init seed/rearm: predictable temp name, symlink-following writes/deletes, secrets in seed |
| CORE-9 | low | fixed | [users](src/freebsd/users/THREAT.md) | Users: password hashes/plain passwords handled as ordinary Strings, and accepted unvalidated |
| CORE-10 | low | partly-fixed | [users](src/freebsd/users/THREAT.md) | Users: libutil fd and error handling details |
| CORE-11 | low | fixed | this file | CI workflows: floating third-party action tags, no job permissions on the spec workflow, un-pinned toolchain |
| CORE-12 | low | fixed | this file | Examples that are copied as templates contain `/tmp` privileged-open and log-injection patterns |
| CORE-13 | low | fixed | [privdrop](src/freebsd/privdrop/THREAT.md) | `Privdrop::Env.scrub` list is incomplete |
| FS-1 | low | fixed | [fstab](src/freebsd/fstab/THREAT.md) | Fstab#write inherits all AtomicFile weaknesses (symlink replaced, no fsync, non-exclusive temp, path chmod/chown) |
| FS-2 | low | fixed | [fstab](src/freebsd/fstab/THREAT.md) | Fstab entries: vfstype, options and `#` are written unescaped (line/field injection) |
| FS-5 | low | partly-fixed | [zfs](src/freebsd/zfs/THREAT.md) | Pool.create skips the in-use / mounted-device checks that zpool(8) performs |
| FS-6 | low | partly-fixed | [devfs](src/freebsd/devfs/THREAT.md) | Devfs rulesets are replaced non-atomically and rollback failure is swallowed (fail-open window) |
| FS-7 | low | fixed | this file | Path-based operations follow symlinks by default and use check-then-use (ACL, ExtAttr, FileFlags, Mount, Devfs) |
| FS-8 | low | fixed | this file | Embedded NUL bytes silently truncate strings passed to C |
| FS-9 | low | fixed | [be](src/freebsd/be/THREAT.md) | BE: only `create` validates names; `snapshot_path` and `import` accept arbitrary datasets/streams |
| JAIL-8 | low | fixed | [bhyve](src/freebsd/bhyve/THREAT.md) | bhyve error output is buffered without a limit |
| JAIL-9 | low | fixed | [bhyve](src/freebsd/bhyve/THREAT.md) | VM name beginning with `-` becomes an option of bhyve/bhyveload |
| JAIL-10 | low | fixed | [jail](src/freebsd/jail/THREAT.md) | `Spec#host_mounts` joins the mount point without normalising `..` |
| JAIL-11 | low | fixed | [rctl](src/freebsd/rctl/THREAT.md) | `Rctl.load_conf(replace: true)` removes all limits first and swallows errors when restoring |
| JAIL-12 | low | fixed | [jail](src/freebsd/jail/THREAT.md) | Throttle pipe numbers are chosen without a lock |
| JAIL-13 | low | fixed | [oci](src/freebsd/oci/THREAT.md) | OCI tmpfs size can wrap to 0 (unlimited); other numeric conversions |
| JAIL-14 | low | fixed | [oci](src/freebsd/oci/THREAT.md) | OCI runtime state root: no check of owner or mode of an existing root; unbounded read of config.json |
| JAIL-15 | low | fixed | [oci](src/freebsd/oci/THREAT.md) | `Runtime#alive?` fails open when the jail's process list cannot be read |
| JAIL-17 | low | fixed | [mac](src/freebsd/mac/THREAT.md) | MAC bsdextended rule DSL passes some strings through unvalidated |
| NET-2 | low | fixed | [net](src/freebsd/net/THREAT.md) | Routes#apply rollback deletes replaced routes instead of restoring them |
| NET-3 | low | partly-fixed | [nvlist](src/freebsd/nvlist/THREAT.md) | Key material survives in unwiped heap copies; README implies the caller can wipe it |
| NET-4 | low | fixed | [netgraph](src/freebsd/netgraph/THREAT.md) | Netgraph reply handling trusts the next message on the control socket and has no wait bound |
| NET-5 | low | fixed | [net](src/freebsd/net/THREAT.md) | Cipher "none" is accepted from strings, silently producing an unencrypted data channel |
| NET-6 | low | fixed | [net](src/freebsd/net/THREAT.md) | Public `IPAddress.new` does not validate byte length against the family |
| PF-1 | low | fixed | [net](src/freebsd/net/THREAT.md) | Embedded NUL accepted in rule strings and in IP text (validation/kernel mismatch) |
| PF-2 | low | fixed | [pf](src/freebsd/pf/THREAT.md) | Anchor names: only the leading '/' is rejected, '..' and '//' pass |
| PF-5 | low | fixed | [pf](src/freebsd/pf/THREAT.md) | The /dev/pf descriptor outlives privilege drops and is inherited by fork() children |
| PF-6 | low | fixed | [pf](src/freebsd/pf/THREAT.md) | Unbounded growth loops driven by kernel-reported sizes |
| PKG-5 | low | fixed | [release](src/freebsd/release/THREAT.md) | Unbounded downloads and bodies, and no overall deadline |
| PKG-7 | low | fixed | [archive](src/freebsd/archive/THREAT.md) | `Archive::Entry.from_handle` can raise `ArgumentError` on crafted headers |
| PKG-11 | low | fixed | [pkg](src/freebsd/pkg/THREAT.md) | Exceptions from the user's event callback unwind through libpkg frames |
| PKG-12 | low | fixed | [pkg](src/freebsd/pkg/THREAT.md) | `Pkg.bootstrap!` and `Pkg.init` inherit the caller's environment; libpkg lets the environment override configuration |
| PKG-14 | low | fixed | [unbound](src/freebsd/unbound/THREAT.md) | Raw `Unbound::Record.new` allows a backslash that breaks out of the single-quoted `local-data:` string |
| PKG-15 | low | fixed | [unbound](src/freebsd/unbound/THREAT.md) | `Unbound::Control` over TCP is plaintext unless a context is given, and the TLS client does no hostname check |
| PKG-17 | low | fixed | [cloud_init](src/freebsd/cloud_init/THREAT.md) | Plaintext passwords and private host keys are placed in the seed ISO; not zeroized; no warning for `plain_text_passwd` |
| SBX-8 | low | fixed | this file | No inherited-fd sweep before `cap_enter`; `open` directive hands out full-rights fds by default |
| SBX-9 | low | fixed | [casper](src/freebsd/casper/THREAT.md) | `fileargs` opens declared files with unlimited rights and follows symlinks |
| SBX-10 | low | fixed | [capsicum](src/freebsd/capsicum/THREAT.md) | Path strings reach `*at` syscalls without NUL check; no `O_NOFOLLOW`/`O_EXCL` for sandbox writes |
| SBX-11 | low | partly-fixed | [privsep](src/freebsd/privsep/THREAT.md) | `Privsep::Secret` hygiene has gaps that contradict its stated guarantees |
| SBX-12 | low | fixed | [privdrop](src/freebsd/privdrop/THREAT.md) | `Privdrop.drop` is not self-checking; `Env.scrub` is an incomplete denylist applied after setuid |
| SBX-13 | low | fixed | [privsep](src/freebsd/privsep/THREAT.md) | Strings chosen by a child flow unsanitised into main's stderr and the audit record |
| SBX-14 | low | fixed | [casper](src/freebsd/casper/THREAT.md) | Several descriptors are created without close-on-exec |
| SBX-15 | low | fixed | [privsep](src/freebsd/privsep/THREAT.md) | Descriptors received from a peer are closed only by finalizers (unconfirmed accumulation) |
| SYS-2 | low | fixed | [audit](src/freebsd/audit/THREAT.md) | Time fields and other conversions in BSM headers raise non-ParseError exceptions |
| SYS-3 | low | fixed | [audit](src/freebsd/audit/THREAT.md) | Audit text tokens are built by concatenation with no escaping (forgeable fields) |
| SYS-4 | low | fixed | [audit](src/freebsd/audit/THREAT.md) | Audit commit errors are ignored (silent loss of audit records) |
| SYS-5 | low | fixed | [procctl](src/freebsd/procctl/THREAT.md) | Reaper.kill / pids / terminate_all act on the nearest reaper even when the caller is not one |
| SYS-6 | low | accepted | [procctl](src/freebsd/procctl/THREAT.md) | Reaper.reap collects every zombie child, including children Crystal is still waiting for |
| SYS-7 | low | fixed | [kld](src/freebsd/kld/THREAT.md) | Kld.load passes the name straight to kldload(2); a path loads any file |
| SYS-8 | low | fixed | this file | Raw LibC path calls do not reject embedded NUL in the String |
| SYS-9 | low | fixed | [kqueue](src/freebsd/kqueue/THREAT.md) | Kqueue#watch_vnode(path) opens blocking and follows symlinks by default |
| SYS-10 | low | fixed | [procstat](src/freebsd/procstat/THREAT.md) | procstat memory_map trusts a hard-coded kinfo_vmentry size |
| SYS-11 | low | fixed | [procstat](src/freebsd/procstat/THREAT.md) | Procstat::Process detail calls act on a stored pid (pid reuse) |
| SYS-12 | low | fixed | [devd](src/freebsd/devd/THREAT.md) | devd client: unbounded line buffer, last-value-wins field parsing |
| SYS-13 | low | fixed | [kenv](src/freebsd/kenv/THREAT.md) | LoaderConf reads and replaces files by path (inherits the AtomicFile weaknesses) |
| CORE-14 | info | not-applicable | this file | `Process.run` sites (pkg, chroot, bhyve): classification note |
| CORE-15 | info | not-applicable | [release](src/freebsd/release/THREAT.md) | HTTP client in `release/` does not cap redirects/headers per host and keeps no cookie jar (info), request headers copied |
| FS-10 | info | fixed | [mount](src/freebsd/mount/THREAT.md) | Mount::Spec accepts no nosuid/noexec defaults and relative `from` |
| FS-11 | info | fixed | [zfs](src/freebsd/zfs/THREAT.md) | Pool::features walks a global table one entry past its end |
| FS-12 | info | fixed | [acl](src/freebsd/acl/THREAT.md) | Kernel/library-supplied counts and nested nvlists are trusted without limits |
| FS-13 | info | partly-fixed | [zfs](src/freebsd/zfs/THREAT.md) | libzfs/libbe handles are released by GC finalizers without the lock |
| JAIL-16 | info | accepted | [jail](src/freebsd/jail/THREAT.md) | Jail handles by jid are reused across removal (spawn/remove/update by number) |
| NET-7 | info | fixed | [net](src/freebsd/net/THREAT.md) | WireGuard config loaders read a key file without checking mode, ownership or symlinks |
| NET-8 | info | fixed | [net](src/freebsd/net/THREAT.md) | Netlink requests block the runtime thread and ignore truncated datagrams |
| NET-9 | info | fixed | [net](src/freebsd/net/THREAT.md) | Caller-controlled strings reach kernel module loading and netgraph paths without validation |
| NET-10 | info | fixed | [net](src/freebsd/net/THREAT.md) | Vnet.open forks the Crystal process directly |
| NET-11 | info | fixed | [net](src/freebsd/net/THREAT.md) | pfsync state synchronisation has no authentication (documentation) |
| PF-3 | info | fixed | [pf](src/freebsd/pf/THREAT.md) | Transaction rollback errors are swallowed |
| PF-4 | info | fixed | [pf](src/freebsd/pf/THREAT.md) | Default `anchor: ""` means the whole firewall |
| PF-7 | info | fixed | [dummynet](src/freebsd/dummynet/THREAT.md) | Dummynet raw socket created without close-on-exec |
| PF-8 | info | fixed | [dummynet](src/freebsd/dummynet/THREAT.md) | Dummynet reply parsing trusts kernel-supplied C strings |
| PF-9 | info | fixed | [pf](src/freebsd/pf/THREAT.md) | Non-reentrant libc lookups |
| PF-10 | info | partly-fixed | [sysctl](src/freebsd/sysctl/THREAT.md) | sysctl.set takes any name and an unterminated string |
| PKG-8 | info | fixed | [archive](src/freebsd/archive/THREAT.md) | Entry fields are raw and unsanitised, and carry setuid bits (informational, for consumers) |
| PKG-13 | info | fixed | [pkg](src/freebsd/pkg/THREAT.md) | Documentation of `ForceMissing` flags is wrong in a security-relevant way |
| PKG-16 | info | fixed | [unbound](src/freebsd/unbound/THREAT.md) | `Unbound::Config#option` accepts any server option, including file/code loading ones |
| PKG-18 | info | accepted | [cloud_init](src/freebsd/cloud_init/THREAT.md) | Unvalidated values forwarded to nuageinit (sudo/doas rule bodies, user and file names) |
| SBX-16 | info | partly-fixed | this file | Smaller items |
| SYS-14 | info | accepted | [inotify](src/freebsd/inotify/THREAT.md) | Inotify events report a path string, not the object that was watched |
| SYS-15 | info | fixed | [kqueue](src/freebsd/kqueue/THREAT.md) | Kqueue max event count and fiber polling have no upper bound (callers only) |

## Service processes

Each service is its own process with an nvlist-only API (see Controls, rule 9). Module notes: the
`THREAT.md` next to each README; the protocol and process kinds are in
[`privsep/THREAT.md`](src/freebsd/privsep/THREAT.md) (SVC-1 to SVC-10).

| Service | Process | Why | Notes |
|---|---|---|---|
| [archive](src/freebsd/services/archive/THREAT.md) | Capsicum, no privileges | parses untrusted archives; works only on descriptors it is given | limits: filters, entries, entry size, total bytes (decompression bombs); CPU and memory per call must be bounded by the launcher (rlimits) |
| [release](src/freebsd/services/release/THREAT.md) | unprivileged, no `cap_enter` | needs the network | https-only mirror allow-list (also for redirects), version and size limits, destination only through a directory descriptor |
| [cloud_init](src/freebsd/services/cloud_init/THREAT.md) | Capsicum | seed building is pure computation; `rearm` works through a rights-limited directory descriptor | in-memory ISO writer (libarchive's needs a path after `cap_enter`); plaintext passwords and private keys refused |
| [rc_conf](src/freebsd/services/rc_conf/THREAT.md) | Capsicum | edits rc.conf through a directory descriptor | operator policy: `*_flags` and `*_program` allowed means code execution as root at the next service start |
| [rc_service](src/freebsd/services/rc_service/THREAT.md) | root, no `cap_enter` | runs rc scripts (`exec`) | service-name and action allow-lists, bounded output; no script timeout; scripts of an untrusted root need the explicit trusted flag |
| [host](src/freebsd/services/host/THREAT.md) | unprivileged, no `cap_enter` | sysctl, devstat, memstat and procstat do not work in capability mode | metric-group allow-list; `process_usage` for allowed uids/pids only (default none) |
| [unbound](src/freebsd/services/unbound/THREAT.md) | Capsicum | control socket through `connectat` on a directory descriptor, conf.d through a directory descriptor | zone-suffix, record-type, TTL and record-count limits |
| [zfs](src/freebsd/services/zfs/THREAT.md) | root, no `cap_enter` | libzfs opens `/dev/zfs` and zvol nodes by path | dataset-prefix containment, size and count caps, never mounts, send or receive; open risks SZ-3 (no pool quota), SZ-4 (a never-ending image pipe holds the lock) |
| [pkg](src/freebsd/services/pkg/THREAT.md) | root, no `cap_enter` | runs package scripts, network, new paths | package-name and repository allow-lists, fixed jail or chroot target; open risk SP-1 (dependencies of an allowed package are not checked against the list) |
| [sqlite](src/freebsd/services/sqlite/THREAT.md) | Capsicum | database held through a directory descriptor, WAL included | named statements by default, ad-hoc SQL behind an authorizer; one session per edge, rolled back on disconnect |

Defaults to know: an empty `Handler` configuration allows nothing; a `limit` command can only narrow; refusals
are declared `benign: true` errors so a probing client does not spend the error budget, while undeclared
errors always count.

## General issues

Findings that span three or more modules, live in the shared primitives (`SafeFS`, `AtomicFile`, `FiberPoll`), or are not in a module (examples, CI workflows, build files).

### CORE-2 `make_home` and `remove_home` follow symlinks inside an untrusted `root:` prefix (jail or mounted disk escape)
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

### CORE-4 `AtomicFile.write_if_changed`: symlink/hardlink/metadata handling, no O_EXCL, no fsync, TOCTOU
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

### CORE-11 CI workflows: floating third-party action tags, no job permissions on the spec workflow, un-pinned toolchain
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

### CORE-12 Examples that are copied as templates contain `/tmp` privileged-open and log-injection patterns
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

### FS-7 Path-based operations follow symlinks by default and use check-then-use (ACL, ExtAttr, FileFlags, Mount, Devfs)
- Severity: low
- Status: fixed
- Where: src/freebsd/acl/api.cr:42,67,88,95 (`follow: true`, `delete` = `get` + `set`); src/freebsd/ext_attr/api.cr:35,83,95,112 (`follow: true`); src/freebsd/file_flags/api.cr:42,69,112-121 (`change` = stat, compute, chflags by path); src/freebsd/mount/api.cr:123,132-135,146 (`unmount(spec.path)` after `mount`, `find` after nmount); src/freebsd/devfs/ruleset.cr:131-146,279-283 (`open(path)`)
- Class: filesystem (symlink following, TOCTOU)
- Attacker / precondition: an unprivileged user who controls a directory component or the final path element and a privileged caller that operates by path in it (cleanup tool, jail provisioning, backup restore).
- Impact: a path swapped for a symlink between the check and the call makes `chflags`, `setfacl`, `extattr_set` or `unmount` hit a different object (for example setting `uchg`/`schg` on, clearing the ACL of, or setting a `system` attribute on, a file the attacker pointed to). `FileFlags.change` also reads flags from one file and writes the result to whatever is at the path at write time. `Mount.with` unmounts by path in `ensure` (mount/api.cr:123), so if the path now resolves to something else mounted, that is unmounted (with `force` after 2 s).
- Evidence: all calls use `path.to_s` with the non-`_link`/non-`_fd` syscalls by default; no `O_NOFOLLOW` open + `f*` call pattern in any of these modules. The API does accept `IO::FileDescriptor` and `follow: false`, so the safe form exists but is not the default and not recommended in the READMEs.
- Fix: document the fd form (`File.open(path, ...)` with `O_NOFOLLOW` then `ACL.get(fd)`, `ExtAttr.*(fd)`, `FileFlags.get/set(io)`) as the way to operate on untrusted trees; change `FileFlags.change` to open once and use `fstat`/`fchflags`; for `Mount.with` unmount by the `fsid` returned by `mount` (compare `Mount.find(path).fsid`) before unmounting.
- Control: `ACL.delete(path, follow: true)` and `FileFlags.change(path, ...)` (so `add`, `remove`, `modify` by flag list) open the path once (`FileFlags` with O_NONBLOCK so a FIFO does not block; falls back to the path only on EACCES) and read/modify/write through the descriptor, closing the check-then-use gap. `Mount.with` records the mounted `fsid` and refuses to unmount a path that now holds a different file system (`Mount::Error`). `Devfs.with_mount` uses `O_NOFOLLOW`. (src/freebsd/acl/api.cr, file_flags/api.cr, mount/api.cr)
  Update (15.2.0): `ACL.get/get?/set/delete/extended?`, `ExtAttr.get/get?/get_string(?)/has?/set/delete(?)/list/all`, `FileFlags.get/set/change` (and so `add/remove/modify`) default to `follow: false`: a symlink in the last component is not followed (`acl_*_link_np`, `acl_extended_file_nofollow_np`, `extattr_*_link`, `lstat`/`lchflags`). `FileFlags.change` now opens the path once with `O_NOFOLLOW` (unless `follow: true`) and works through the descriptor, so the read-modify-write is race-free for regular files/dirs too; only a symlink itself falls back to the path (lchflags). `follow: true` opts in. READMEs and module docs updated. `mount`/`devfs` have no follow flag in their path forms, so nothing to change there (not applicable).
- Test: spec/file_flags/hardening_spec.cr "changes flags through one descriptor and still works for a normal file", "does not block on a FIFO"; ACL/Mount fsid logic has no unprivileged spec (needs a mount: root only).; update (15.2.0): spec/acl/hardening_spec.cr "does not follow a symlink in the last component by default (FS-7)"; spec/ext_attr/ext_attr_spec.cr "does not follow symlinks by default, only with follow: true (FS-7)"; spec/file_flags/file_flags_spec.cr "does not follow a symlink by default, only with follow: true (FS-7)" (pending on file systems without flags/symlink attributes)
- Residual risk / behaviour change (15.2.0): BREAKING: a path that is a symlink now addresses the link, not its target (ACL on a link raises `NotSupportedError`/`Error`, `user` extattrs on a link are refused on UFS, `FileFlags.add(link, ...)` changes the link); callers that meant the target pass `follow: true`. Intermediate path components are still resolved by the kernel. `ACL.nfs4?/posix1e?/supported_types` (pathconf) still follow links but only query the file system type. `follow: true` for ACL/ExtAttr on a path uses the path, not an fd (as before).
### FS-8 Embedded NUL bytes silently truncate strings passed to C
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

### SBX-8 No inherited-fd sweep before `cap_enter`; `open` directive hands out full-rights fds by default
- Severity: low
- Status: fixed
- Where: src/freebsd/capsicum/capability.cr:14-21 (`sandbox!`), src/freebsd/sandbox/define.cr:524-533 (the `open` directive applies rights only if `rights:` is given), define.cr:577-592 (no `closefrom`, no fd enumeration before `Capsicum.sandbox!`); src/freebsd/privsep/supervisor.cr:89 (children keep stdin/stdout/stderr and anything else open before the fork)
- Class: privilege and sandboxing (fd leak)
- Attacker / precondition: the process is started with extra open descriptors (daemon wrapper, inherited logfile/socket) or the program opens something before `Sandbox.define`; code execution in the sandboxed body.
- Impact: `cap_enter` does not restrict descriptors that already exist. Every fd the process still holds keeps all its Capsicum rights inside the sandbox. A grep over the six areas finds no `closefrom`/`close_range`; the library cannot guarantee "only the declared resources are reachable". Separately, a handle returned by `open("db", File) { ... }` has all rights (fchmod, fchown, ftruncate, mmap with exec) unless the caller passes `rights:`.
- Evidence: `rg "closefrom|close_range"` over the areas returns nothing; the `open` directive code path at define.cr:524-533 has no default.
- Fix: before `sandbox!` enumerate descriptors (`fcntl(F_CLOSEM)`/`closefrom(3)` above the declared set, or `procstat`-style `kinfo_file` walk) and either close or rights-limit them. Give `open` a default minimal right set for `IO::FileDescriptor` handles.
- Control: the `open` directive (sandbox/define.cr, `Sandbox.__apply_default_file_rights`) now limits an `IO::FileDescriptor` handle with no `rights:` to what its open mode needs (seek, fstat, fcntl, event, flock, mmap, plus read and/or write+fsync by `F_GETFL`); never fchmod/fchown/ftruncate/futimes/mmap_x. `rights: false` keeps an unrestricted fd.
  Update (15.2.0): `FreeBSD::Capsicum.open_descriptors` (capsicum/descriptors.cr) lists every open fd (counted with `kern.proc.nfds`) with type, kernel path (`fcntl(F_KINFO)`), the FD_CLOEXEC flag and dev/ino. `Capsicum.close_inherited(keep:, only:)` closes descriptors above stderr that lack FD_CLOEXEC and are not in `keep` (Crystal opens all its own fds close-on-exec, so those are never touched); with `only:` each candidate must also match a listed descriptor on fd, type, dev and inode, so a reused fd number is not closed. `Capsicum.sandbox!(close_inherited: true, keep: [...])` runs it right before `cap_enter`. `Sandbox.define` gets a `close_inherited` / `close_inherited keep: [fd, ...]` directive: the macro emits an outermost pre-runtime `main_user_code` frame that calls `Capsicum.snapshot_inherited!` (non-CLOEXEC fds >= 3 at process start, before the runtime, helpers or privsep sockets exist) and the directive closes exactly that snapshot (minus `keep`) just before `Capsicum.sandbox!`; library-created non-CLOEXEC fds (Casper channels, helper sockets, pdfork descriptors, privsep sockets) are therefore never swept. READMEs of capsicum and sandbox updated.
- Test: spec/sandbox/sbx_hardening_spec.cr "limits an opened file to what its open mode needs, unless rights: false" (ro / r+ / raw handles in a built fixture).; update (15.2.0): spec/capsicum/descriptors_spec.cr ("lists descriptors with type, path and the close-on-exec flag", "closes only inheritable, unkept descriptors of the given set", "never closes stdio and does not match a reused fd number"); spec/sandbox/sbx_hardening_spec.cr "keeps inherited descriptors open by default" and "closes inherited descriptors with close_inherited, except keep" (fixtures sbx_keep_inherited.cr / sbx_close_inherited.cr, run via `sh -c 'exec bin 3<f 4<f 5<f'`).
- Residual risk / behaviour change (15.2.0): `Sandbox.define` now sweeps by default; `close_inherited false` turns it off and `close_inherited keep: [fd, ...]` spares descriptors. A program that calls `Capsicum.sandbox!` directly still has to ask (`close_inherited: true` with `keep:`), because without the process-start snapshot a bare sweep would close the library's own non-close-on-exec descriptors (Casper channels, helper sockets).
  Update (15.2.0, default): `Sandbox.define` runs the sweep unless `close_inherited false` is given (src/freebsd/sandbox/define.cr); spec/sandbox/sbx_hardening_spec.cr "closes inherited descriptors by default" and "keeps inherited descriptors open with close_inherited false".

### SYS-8 Raw LibC path calls do not reject embedded NUL in the String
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

### CORE-14 `Process.run` sites (pkg, chroot, bhyve): classification note
- Severity: info
- Status: not-applicable
- Where: src/freebsd/pkg/ensure.cr:40, rc/service.cr:126,128, bhyve/guest.cr:77,116, oci/runtime.cr:293, jail/process.cr:159
- Class: process execution
- Evidence: absolute paths, argv arrays, no shell. `bhyve/guest.cr:116` passes `spec.name`/`disk`/`host_root`/`-e` pairs to bhyveload as separate arguments; `disk` and `name` beginning with `-` would be taken as options by bhyveload (argument injection: `["-m", mem, "-d", disk, ..., name]` puts `name` last and options before, but a `name` such as `-h` after other options is still parsed because there is no `--` separator, bhyveload uses getopt). Whether names are validated is the bhyve reviewer's scope (`VM.valid_name?` exists, vm.cr:123); `pkg/ensure.cr:40` inherits the environment (`pkg bootstrap` runs with the caller's `PATH`/`LD_*`/proxy vars) and runs with stdout/err inherited.
- Fix: insert `--` / validate leading `-`; use `clear_env: true` with a fixed PATH for pkg bootstrap.
- Control: sites are outside my area (bhyve/pkg belong to other agents); rc/service.cr:126,128 verified: absolute path, argv array, `clear_env: true`, fixed PATH, no shell.
- Test: -
- Residual risk / behaviour change: Info; classification note. the bhyveload `--`/leading-dash and pkg bootstrap environment points stay with the bhyve and pkg agents.

### SBX-16 Smaller items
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

### Controls in shared code

- .github/workflows/*.yml: no `pull_request_target`, no secrets referenced, no `${{ github.event.* }}` interpolated into `run:` scripts, Pages deploy only on push to master/workflow_dispatch with job-minimal `permissions`.
- The kernel enforces authorization (root, securelevel, jail flags) for every operation here. The READMEs state this (pf/README.md:12-13, dummynet/README.md:14,154, sysctl/README.md:88,101). The code maps EPERM to `PermissionError` rather than ignoring it.
- archive/*: nothing here touches the filesystem. Reader and Writer work on `IO` only (reader.cr, writer.cr). Entry paths are returned as data and never opened, so extraction path traversal is out of scope for this library.
- No `Process.run`, backticks, `system` or shell invocation anywhere in these directories (grep verified); all work is via syscalls/libraries, so there is no PATH or argument-injection surface here.
- src/freebsd/atomic_file.cr:29 temp name carries `Random::Secure.hex(4)` plus pid; temp is in the same directory so `rename(2)` is atomic; `ensure` removes the temp on failure (atomic_file.cr:35-37); `File.chmod` after write defeats the umask (atomic_file.cr:32).

## Call-site classification

Cross-cutting sweep: call-site classification (src/, grep of Process.run/new/exec, backticks, system, sh -c, File.write/open/rename/delete/chmod/chown/tempname, Dir.mkdir, FileUtils, Tempfile, ENV[, Random)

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


## Review limits

What each reviewer did not or could not check.

### Core: users, rc, atomic_file, release client, examples, CI, cross-cutting sweep

- Did not execute any code (read-only); CORE-1 `rm_r` behavior verified from the Crystal stdlib source, not by running it. libutil behavior (pw_tmp fd lifetime, pw_fini cleanup, lock/rename inode issue) is from memory: /usr/src is not on this host.
- Not reviewed in depth (other areas): jail/process.cr fork/exec fd closing, oci/, bhyve/, release/archive parsing, cloud_init YAML generation, unbound/fstab/loader_conf generated-config injection, casper/privsep/sandbox code, pf/net/netlink parsing.
- The Makefile was read: `version` rewrites `src/**` with sed via `$f.tmp` and `mv` in the working tree (dev-time only, trusted input); `tag`/`spec` targets are benign; no findings.
- shard.yml: dev dependencies only (ameba, sqlite3), no runtime shard dependencies; nothing to report.
- Examples other than those listed were skimmed for `Process`/`File`/`ENV`/`/tmp`/secret handling only.

### Sandboxing primitives: casper, capsicum, privsep, sandbox, privdrop, nvlist

- The behaviour of libcasper, libcap_fileargs/net/sysctl/pwd/grp/syslog and libbsm internals (enforcement of fileargs exact-match, net limit semantics, `MAX_AUDIT_RECORDS` use in `au_open`) was taken from the headers and the bindings; the libbsm and libcap sources are not on this host.
- Deep nvlist nesting: libnv `nvlist_unpack` is iterative (checked in /usr/src/sys/contrib/libnv/nvlist.c:1098-1225), and a nesting depth of 20000 (1.2 MB) unpacked and destroyed cleanly in a C test on a 512 MB stack. I did not test the 8 MB Crystal fiber stack. The only recursive Crystal code is `PullParser#to_h`, which these areas do not call on untrusted data.
- Kernel behaviour (capability inheritance on `accept`, `O_RESOLVE_BENEATH` corner cases, `PROC_TRACE_CTL` persistence across `setuid`) was not tested. The test VM was not used.
- `src/freebsd/casper/codec/json.cr` and `yaml.cr` (optional codecs), `casper/integrate/{dns,net,log}.cr` bodies beyond the hooks, and the READMEs' example code were only skimmed.
- Spec files were not read. Nothing was executed against the repo.

### Networking: net, netlink, netgraph

- Kernel behaviour was only checked where stated (netlink `so_cred` privilege check, ng_socket attach check, libnv has no bzero). libnetgraph's sources are not installed here, so its socket flags and `NgAllocRecvAsciiMsg` NUL-termination (node.cr:101-105) are unverified.
- No code was run against the kernel (no root, no VM used): ioctl struct layouts (spec/netgraph/layout_spec.cr, lib_net.cr offsets) and ioctl numbers were not re-derived from headers.
- net/bridge_vlan.cr, bridge.cr member/STP logic, nexthop_object.cr and neighbor.cr were read for parsing and bounds only; all slicing is bounds-checked, no Pointer arithmetic on untrusted lengths besides NET-4.
- Netlink multicast message authenticity (Monitor) is assumed to be guaranteed by the kernel; messages are not otherwise validated beyond the header and attribute lengths.

### Firewall and tuning: pf, dummynet, sysctl

- Struct layouts in pf/lib_pf.cr (PfrAddr, PfiocTable, PfiocIface, PfiKif and the ioctl numbers) and dummynet/lib_dummynet.cr against /usr/include/net/pfvar.h and netinet/ip_dummynet.h were not compared field by field. Layout bugs would be a memory-safety issue.
- The remaining parts of pf/dsl.cr (about 700 lines of option setters), pf/rule.cr, pf/rule_netlink.cr, pf/ether.cr and pf/state.cr were only sampled with grep for conversions, string handling and external calls. The same applies to dummynet/types.cr, except the range checks.
- FreeBSD::Netlink (src/freebsd/netlink.cr) parsing of kernel replies is another reviewer's area. I only used it as called from pf.
- Kernel behaviour (how pf resolves `../` in anchors, how sysctl terminates strings) is from memory, not verified here. Nothing was executed, and the test VM was not used.

### File systems: zfs, be, mount, fstab, devfs, acl, ext_attr, file_flags

- Nothing was executed against ZFS, devfs or nmount (no pool, no root, no test VM was used; read-only review). FS-3, FS-4, FS-5 and FS-6 rest on the code plus libzfs/devfs semantics as I know them, not on a reproduction. One experiment was run: a tiny C program showed `acl_calc_mask` keeps the same `acl_t` pointer (no double free in `List#with_calculated_mask`, acl/list.cr:134-144), so that was dropped.
- libzfs, libbe, libzutil, libc ACL/extattr code and the kernel (nmount, devfs, chflags) were treated as black boxes; the quality of their validation of names, streams, and pool configs was not audited.
- src/freebsd/atomic_file.cr was read only to the extent fstab uses it (see FS-1); the main AtomicFile review belongs to another area.
- Not reviewed in depth: acl/types.cr, file_flags/flag.cr, the per-module errors.cr files (enum and error-mapping only), zfs/pool_spec.cr's nvroot details beyond the points above, and the `.cr` spec files (not shipped code). README text was compared with the code only for security-relevant claims (atomic write, root requirements); the claim "atomic write" for Fstab (fstab/README.md:65-67) holds for readers (rename) but not for crash safety (FS-1).

### Containers and VMs: jail, bhyve, oci, rctl, cpuset, mac

- Nothing was executed (no jail, mount, bhyve or rctl calls): all findings come from reading the code, except the libvmmapi disassembly (JAIL-5). JAIL-6 (TIOCSTI/session semantics) and the nested-mount case of JAIL-2 rely on FreeBSD kernel behaviour I know but did not test. JAIL-3 and JAIL-15 are code-path reasoning only.
- Out of my directories and not reviewed: Mount (spec.cr, api.cr), Devfs (rule parsing and ruleset code), Net, PF, Dummynet, Procstat, Sysctl, Kld, AtomicFile and Privdrop internals. They were read only where the areas above call into them (nmount follows symlinks, devfs rule words, privdrop failures raise).
- bhyve internals (what bhyve(8) does with `fw_cfg` `string=`/`file=` values containing commas, whether guests can make it log unboundedly) and libugidfw's tokenizer were not checked.
- The jail/bhyve/oci/rctl/cpuset/mac spec/ directory and shell scripts were not reviewed.
- Windows or non-FreeBSD stubs (`UnsupportedPlatformError` branches) were skipped.

### Packages, images, config generation: pkg, release, archive, cloud_init, unbound

- Did not run any spec, nor unbound/libpkg/libarchive, nor the VM. All findings are from reading the code plus read-only inspection of /usr/local/include/pkg.h (pkg 2.9.4), `man pkg-add`/`pkg.conf`, `strings` of libarchive and libpkg, /usr/share/flua/nuage.lua, and one `crystal run` of `Time.unix` bounds.
- PKG-9/PKG-10 are checked against the pkg 2.9.4 header on this host. CI's FreeBSD 15.1 may ship a different libpkg ABI. The binding must be checked against that header too.
- PKG-14 (lexer treatment of `\'`) and PKG-15 (Crystal's TLS host check when `hostname` is nil) were not confirmed by execution.
- libarchive's internal temp-file handling for the ISO writer (mkstemp/unlink/CLOEXEC, TMPDIR use) is assumed from libarchive's documented behaviour, not checked in the binary.
- Did not review `pkg/package.cr`, `pkg/iterator.cr`, `pkg/load_flags.cr`, `pkg/dependency.cr` line by line beyond the NULL/ownership patterns (grep) and the `pkg_el` accessors. `Package` finalizers running after `pkg_shutdown` were not examined.
- `AtomicFile.write_if_changed` (used by `Unbound::Config#write` and `Zone#persist`) is out of scope (another reviewer); both inherit its issues.
- Network behaviour of Crystal's `HTTP::Client` (default TLS verification, redirect handling in the std-lib) was taken from the std-lib's documented behaviour, not from a live test.

### Introspection and events: audit, procstat, procctl, kqueue, inotify, kld, kenv, devd, host

- I did not run the specs or touch the VM; all findings are from reading the source, `man procctl`, and three tiny read-only Crystal experiments (static-array pointer behaviour, `Time.unix`/`Span` overflow, `UInt32#to_i` overflow). The memory exhaustion in SYS-1 was reasoned, not executed.
- Kernel-side behaviour (devctl quoting, `PROC_REAP_KILL` on a non-reaper, auditpipe read size handling) was not checked against kernel source; SYS-5, SYS-6 and SYS-12 are marked accordingly.
- audit/aue.cr (generated event enums) and audit/activities/*.cr were skimmed only, they contain constants and string tables. Error classes files (errors.cr) in each directory were not analysed.
- audit/lib_bsm.cr, kld/lib_kld.cr, kenv/lib_kenv.cr, procctl/lib_procctl.cr struct layouts were compared by reading, not against the system headers (procstat has a layout spec in the repo that I did not run).
- `FreeBSD::Sysctl`, `Rctl`, `Capsicum` and `AtomicFile` internals are outside my areas (used by host/, devd/rctl.cr, procstat/, kenv/).
- Not verified: behaviour of `devstat_getdevs` freeing `mem_ptr` on its error path (host/disk.cr:149-165).
