# net: security notes

Part of the library-wide [threat model and review](../../../THREAT.md), which has the threat model, the shared controls (`SafeFS`, `AtomicFile`, fail-closed defaults) and the index of all findings. Usage is in the [README](README.md).

## Summary

10 findings: 10 fixed.

| ID | Severity | Status | Finding |
|---|---|---|---|
| NET-1 | medium | fixed | Long-lived privileged sockets are created without CLOEXEC and leak into exec'd children |
| NET-2 | low | fixed | Routes#apply rollback deletes replaced routes instead of restoring them |
| NET-5 | low | fixed | Cipher "none" is accepted from strings, silently producing an unencrypted data channel |
| NET-6 | low | fixed | Public `IPAddress.new` does not validate byte length against the family |
| PF-1 | low | fixed | Embedded NUL accepted in rule strings and in IP text (validation/kernel mismatch) |
| NET-7 | info | fixed | WireGuard config loaders read a key file without checking mode, ownership or symlinks |
| NET-8 | info | fixed | Netlink requests block the runtime thread and ignore truncated datagrams |
| NET-9 | info | fixed | Caller-controlled strings reach kernel module loading and netgraph paths without validation |
| NET-10 | info | fixed | Vnet.open forks the Crystal process directly |
| NET-11 | info | fixed | pfsync state synchronisation has no authentication (documentation) |

## Also affected

Findings recorded under another module that touch this one:

- NET-3 (low, partly-fixed): Key material survives in unwiped heap copies; README implies the caller can wipe it (see [src/freebsd/nvlist/THREAT.md](../nvlist/THREAT.md))

## Controls already in place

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

## Findings

### NET-1 Long-lived privileged sockets are created without CLOEXEC and leak into exec'd children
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

### NET-2 Routes#apply rollback deletes replaced routes instead of restoring them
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

### NET-5 Cipher "none" is accepted from strings, silently producing an unencrypted data channel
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

### NET-6 Public `IPAddress.new` does not validate byte length against the family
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

### PF-1 Embedded NUL accepted in rule strings and in IP text (validation/kernel mismatch)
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

### NET-7 WireGuard config loaders read a key file without checking mode, ownership or symlinks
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

### NET-8 Netlink requests block the runtime thread and ignore truncated datagrams
- Severity: info
- Status: fixed
- Where: src/freebsd/netlink.cr:212,220 (blocking `send`/`recv` on a blocking socket), netlink.cr:218-235 (256 KiB buffer; `recv` flags 0, MSG_TRUNC not checked)
- Class: resource exhaustion
- Attacker / precondition: a busy or wedged kernel netlink handler; a dump datagram larger than 256 KiB.
- Impact: every `Net.*` call blocks all fibers for up to 30 s per `recv` (the timeout is per recv, not per request, so a trickling dump can take unboundedly long); a datagram larger than the buffer is cut, the loop `break`s at line 235 and continues reading, so a dump can come back incomplete without an error. I could not verify that the kernel produces datagrams above 256 KiB.
- Evidence: lines above.
- Fix: pass `MSG_TRUNC` (0x20) and raise when `received > buffer.size`; enforce an overall deadline across the loop; consider using the event loop (non-blocking socket) as Monitor does.
- Control: `Netlink.transact` receives with `recvmsg` and raises `Error` (EMSGSIZE) when the datagram was truncated (`MSG_TRUNC` in `msg_flags`, 0x10: the finding named 0x20, which is wrong on FreeBSD), and enforces an overall `TOTAL_TIMEOUT` (5 min) across a dump on top of the 30 s per-recv timeout (netlink.cr).
  Update (15.2.0): src/freebsd/netlink.cr `transact` no longer uses SO_RCVTIMEO and a blocking recv. Each recvmsg passes MSG_DONTWAIT (0x80, per-call, so the flags of a shared scoped socket are not changed); on EAGAIN the fiber waits through `FreeBSD::FiberPoll.wait` for min(REPLY_TIMEOUT, time left to the TOTAL_TIMEOUT deadline), so other fibers run; a timeout raises ETIMEDOUT. MSG_TRUNC checked against /usr/include/sys/socket.h on this host: 0x00000010 (the code uses 0x10, with msg_flags checked after recvmsg, raising EMSGSIZE; the 0x20 in the old THREAT text is the Linux value). The send is still a blocking call (netlink send to the kernel completes synchronously).
- Test: none (needs an oversized kernel datagram).; update (15.2.0): spec/net/netlink_wait_spec.cr "lets other fibers run while it waits for the reply" (fake peer: AF_UNIX datagram socketpair installed with Netlink.using, peer fiber answers after 300 ms; a ticker fiber must run more than 5 times meanwhile; ran and passes). Truncation (datagram above 256 KiB) could not be tested: an AF_UNIX datagram pair is capped by net.local.dgram.maxdgram, far below 256 KiB, and no real kernel reply that large can be forced.
- Residual risk / behaviour change (15.2.0): FiberPoll polls with sleeps of 1-10 ms, so an idle reply can be up to about 10 ms late and a waiting request wakes up to 100 times a second. Netlink ioctl-free; the pre-existing per-reply wait is 30 s, overall 5 min. truncation and overall deadline were already in place at current master; this adds the non-blocking wait
### NET-9 Caller-controlled strings reach kernel module loading and netgraph paths without validation
- Severity: info
- Status: fixed
- Where: src/freebsd/net/interface.cr:441-449 (`Net.clone` loads `if_<kind>`; the regex limits it to `[a-z][a-z0-9_]*` but any `if_*` module on disk can be loaded), src/freebsd/netgraph/bridge.cr:49 (`Bridge.find(name)` builds `"#{name}:"` without `Netgraph.fixed`), bridge.cr:218 (`Netgraph.ether(interface)` builds `"#{interface}:"`; later steps use the id path), node.cr:199-200 (`node?`)
- Class: authorization / injection into a kernel-interpreted name
- Attacker / precondition: a caller that forwards untrusted strings (for example from an API or config) to `Net.create(kind)` or `Bridge.find/ether`.
- Impact: untrusted `kind` can trigger loading of any `if_*` kernel module present (needs root anyway); untrusted names containing `:` or `.` address other nodes/hooks by path (`foo:bar.`), though node type checks in `ether`/`Bridge.find` limit what is returned.
- Evidence: lines above; `Bridge.create` does validate via `fixed` (bridge.cr:29), `find` does not.
- Fix: run `Netgraph.fixed(name, NG_NODESIZ, ...)` in `Bridge.find` and for interface names in `Netgraph.ether`; keep an allow-list of cloner kinds if `kind` can be untrusted.
- Control: `Netgraph::Bridge.find` and `Netgraph.ether` validate the name with `Netgraph.fixed` (no `:`, `.`, whitespace, brackets, NUL) before building `"name:"` (netgraph/bridge.cr). `Net.clone` keeps its shape check; its doc now warns not to pass untrusted `kind`.
  Update (15.2.0): `Net.create(kind)` / `Net.clone` accept only `Net::KNOWN_KINDS` (bridge tap tun epair lo vlan gif gre wg vxlan pfsync ovpn openvpn lagg disc edsc stf enc me ipsec vmnet pflog; src/freebsd/net/interface.cr). Any other kind raises `InvalidError` before a kernel module is loaded; the existing shape check (`[a-z][a-z0-9_]*`, shorter than IFNAMSIZ) still applies. The opt-out is the named parameter `unknown_kind: true` (src/freebsd/net/spec.cr, documented in net/README.md). All in-repo callers and specs use known kinds, so none needed changing.
- Test: spec/net/security_spec.cr "netgraph names (NET-9)".; update (15.2.0): spec/net/security_spec.cr "interface kind allow-list (NET-9)" (refuses unknown kinds, shape check still applies, known list, unknown_kind: true passes our check and fails in the kernel).
- Residual risk / behaviour change (15.2.0): a caller creating a third-party/other cloner (e.g. :ng_eiface-style or a module not in the list) must now pass `unknown_kind: true`. With that flag, an untrusted kind can still load any `if_*` module (root only). The Netgraph name part was already fixed earlier.
### NET-10 Vnet.open forks the Crystal process directly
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

### NET-11 pfsync state synchronisation has no authentication (documentation)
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
