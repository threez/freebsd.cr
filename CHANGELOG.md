# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [15.2.23] - 2026-12-27

### Security

- services/mount: `linux` mounted an unfiltered devfs in the jail, so root in the
  jail could read and write the disks and the memory of the host. It is now
  mounted with devfs ruleset 4 (`devfsrules_jail`) plus `shm`; when the host has
  not loaded that ruleset, `linux` fails. **Unmount and mount again what an earlier
  version mounted** (`unmount_all`, then `linux`); it stays unfiltered otherwise.

## [15.2.22] - 2026-12-27

### Fixed

- privsep: a call that timed out gave its slot back while the peer was still
  serving it, so an honest client could exceed the peer's `max_in_flight` and
  be trapped. The slot is now held until the late reply arrives; further calls
  wait for it and raise `TimeoutError` at their own timeout.
- privsep: a handler result larger than `max_frame` ended the serving fiber with
  an unhandled exception and left the caller waiting for its timeout. The caller
  now gets a `RemoteError` at once.
- privsep: generated client methods and `emit_*` leaked the copies of their
  descriptor arguments when another argument could not be encoded.
- `Capsicum.open_descriptors` (and with it `close_inherited` and the snapshot of
  `Sandbox.define`) missed descriptors above a lowered `RLIMIT_NOFILE`. It also
  called `fcntl(2)` with a command that is `F_GETLK` on FreeBSD, without its
  argument.
- `Users`: an empty change or expire field in master.passwd(5), which means 0,
  made the whole database unreadable (`InvalidError`).
- `Sysctl` refuses a name with a NUL byte; the kernel looked up only the part
  before it, so `"kern.ostype\0x"` answered for `kern.ostype`.
- `SafeFS`: with `owner:`, a directory whose owner or mode could not be set was
  left behind with the wrong owner and no error. It now raises, and the new
  directory is removed.
- `AtomicFile.write_if_changed` with a `mode` left a file that already held the
  content with its old mode, for example a key readable by everybody.
- `casper/fileargs`: `File.exists?` was not routed to the service (Crystal calls
  the replaced method with `follow_symlinks:`), so in capability mode a declared
  file did not exist.
- `services/sqlite/db`: the `freebsd-sqlite` driver did not compile with
  crystal-db 0.15 (and so with crystal-sqlite3 0.24).

## [15.2.21] - 2026-12-25

### Added

- `Mount.unmount_by_fsid` and `MountPoint#unmount_by_fsid`: unmount a file
  system by its id instead of its path (`MNT_BYFSID`).
- `SafeFS.remove_tree` and `remove_tree_at`: `max_entries` limits the work on a
  tree somebody else filled.
- `SafeFS.list_at`: `max_entries` limits how much of a directory is read.

### Changed

- `SafeFS.remove_tree` works without recursion and without a descriptor per
  level: the depth of a tree is no longer limited by the stack or by the
  descriptor limit.

## [15.2.20] - 2026-12-25

### Added

- `Services::PF#apply`: jail rules in the same one transaction as the forwards
  and guest filters. `Ingress` (inbound pass for a jail address, a port range
  and optional sources) and `Binat` (one-to-one mapping to an address on the
  policy's list), typed, bounded by the new policy settings `ingress_ports`,
  `max_ingress`, `binat_externals` and `max_binats`; both are off until the
  policy lists ports or addresses. The main rule set the service writes now also
  has a `binat-anchor` and calls `throttle/*`, so `Jail::Handle#throttle` works
  next to the service; `prepare` updates a file an older version wrote.
- `Services::PF::Policy` `edit_main_conf`: `prepare` adds the missing anchor lines
  to an operator's own `pf.conf` and loads it. Off by default; then the missing
  lines are logged.
- `PF::Conf`: makes a `pf.conf` call an anchor (`ensure_anchor`): finds what is
  missing, adds the lines where pf.conf's order allows them, checks with `pfctl -n`,
  replaces the file atomically and loads it.
- PF: `binat_to` on `pass` and `match` rules (`binat-to`), Ethernet anchors
  (`ether_anchor` in the DSL, `PF.ether_anchors`).
- `Services::ZfsFilesystem`: jail roots as clones of template snapshots, with a
  quota, snapshots, promote, a trash and `purge`; only filesystems it created below
  the policy's prefix are touched.
- `Services::Jail`: creates, starts, stops and removes jails from a typed record
  and adopts them after a restart. The service builds the jail from its policy
  (root below a prefix, devfs mount, rctl memory and process limits, cpuset, the
  epair as the vnet interface, allow-listed extra parameters); `start` and `stop`
  run the jail's fixed `/etc/rc` and `/etc/rc.shutdown`, never a command of the
  client; only jails carrying `meta.owner` are touched. The `limit` event reports a
  jail that hits its memory or process limit (rctl's `devctl` action through devd).
- `Services::Pkg`: `explicit` (packages that were asked for, not pulled in),
  `remove`, `autoremove` and `install_url` (one `.pkg` file from an `https://`
  prefix of the policy, with a SHA-256 the caller pins and the package name
  checked against the allow-list before libpkg adds it). New policy settings
  `unsigned_repositories`, `url_prefixes` and `max_url_bytes`.
- `Pkg::Repo#signature_type` / `#signed?` and `Pkg::Package.open_file`
  (the manifest of a `.pkg` file).

### Fixed

- `Capsicum.pdfork` (also behind `Jail::Handle#spawn` and `#fork`) with
  Crystal 1.21 and older: when the program held a pipe whose other end was
  closed, setting up the event loop in the child raised, and the exception left
  `pdfork` in the child, which then went on as a second copy of the program with
  its privileges. Such descriptors are skipped now, and no exception leaves the
  child.

### Changed

- `PF.ether_rules` refuses malformed anchor names (`..`, empty components), as
  `PF.rules` does.
- `Services::Pkg` refuses `ensure_installed`, `update_catalog` and `install_url`
  while an enabled repository has `signature_type: none`, unless the policy lists
  it in `unsigned_repositories` (secure by default; a pkgbase mirror needs the
  entry).

## [15.2.19] - 2026-12-24

### Fixed

- `Services::Switch#bind_tap` no longer refuses a guest because of entries the
  kernel only learned (its own MAC on its own tap, another guest's single frame
  with its MAC, an ARP entry or an incomplete one for its address): only static
  bridge entries on another member and permanent neighbor entries with another
  MAC count as bound; the learned ones are replaced (ISSUES 30).

### Added

- `Services::Accounts` (the Users service of the roadmap): users, groups, group
  members and `authorized_keys` below a jail root as a privsep service. Names,
  ids, homes, shells, login classes, member groups and key types come from a
  policy; only accounts in the policy's uid and gid ranges are listed, changed or
  removed; the account files are not edited while a jail runs at the root, nor
  when `etc` or a file in it is a link.
- `Services::TrustedRoot`: the "root and every parent are root-owned and not
  group/world-writable" check, shared by Files and Accounts.
- `Services::PF` policy option `block_tap_frames`: `ether block in quick on tap` in
  the main rule set, which stops a guest's broadcast frame from reaching the host
  around the bridge rules (`isolate_host`, `guest_ports`, `drop_broadcast`). Older
  `pf.conf` texts of the service are recognised and rewritten; an operator's file
  gets a hint in the log (ISSUES 31).
- `Services::Files`: installs bytes a less trusted process rendered at allow-listed
  paths below a jail root as a privsep service (`install`, `remove`, `digest`).
  Policy: root prefixes and path rules with modes, owners and a size limit; no
  setuid bits; the jail root and everything above it must be root-owned and not
  group- or world-writable; below it nothing is followed through a symlink.
  `SafeFS.unlink` is new. README and THREAT.md in `src/freebsd/services/files/`.

## [15.2.18] - 2026-12-23

Guests that cannot pose as each other (issues 26 to 29) and the Mount
service. The spoofing controls are tested through the kernel interfaces and the
rule text, not yet with real bhyve guests; try them on a hypervisor with two
throwaway VMs before relying on them.

### Added

- `Services::PF`: optional uplink and host protection: `protect_network` (block the
  uplink towards the guest network, forwards become `rdr pass`), `isolate_self`
  (block `(self)`, every host address) and `drop_broadcast` (no broadcast or
  multicast from guests except DHCP requests).
- `Services::PF`: per-tap source filters. The rpc `rules(forwards, guests)` with a
  typed `Guest(tap, address)` adds, for each guest, DHCP pass, a drop for any
  other IPv4 source address, an IPv6 drop (`block_ipv6`) and a `quick` pass, and
  makes the bridge rules `keep state (if-bound)`. Policy `guest_taps`,
  `max_guests`, `block_ipv6`, `fail_closed`.
- `Services::Switch`: epairs for jails (`epair`, `destroy_epair`; policy `epair`,
  `max_epairs`) and the netgraph equivalent, an `ng_eiface` on an `ng_bridge`
  (`eiface`, `destroy_eiface`; policy `ng_bridge`, `eiface`, `max_eifaces`).
  Both are owned by description, take the bridge's MTU and are limited;
  `bind_tap` also accepts an epair host side and sets the MAC on its jail side.
- `Services::Switch`: policy options `private_ports` and `mac`, and the rpc
  `bind_tap(owner, tap, mac, address)` that ties an owned tap to one MAC (static
  bridge entry) and one IPv4 address (permanent neighbor entry); taps become
  private ports, `destroy_tap` removes the entries.
- `Net`: static bridge address entries: `Interface#add_static_address(member, mac)`
  (`BRDGSADDR`), `#delete_address(mac)` (`BRDGDADDR`) and `#bridge_addresses`
  (`BRDGRTS`, `BridgeAddress`). With a private port they tie a guest's MAC to
  its port.
- `PF.set_reassemble(enabled, no_df:)`, `PF.reassemble?` and
  `PF.reassemble_no_df?` (`DIOCSETREASS`, and the `reass` field of the status).
- `Services::Mount`: nullfs shares into a jail and the linuxulator mount set
  (linprocfs, linsysfs, devfs, fdescfs, a tmpfs for `/dev/shm`) as a privsep
  service. Policy: source and target prefixes, filesystem types, a mount limit,
  nosuid always (noexec optional). Paths must be clean and symlink-free below
  root-owned, not group- or world-writable directories; a mount is owned by the
  service when it could have made it, so unmounting never touches a host mount.
  README and THREAT.md in `src/freebsd/services/mount/`.

### Fixed

- `Services::PF`: large fragmented packets from a guest to the LAN were lost
  (4000 byte pings), because NAT only sees ports or ICMP ids in the first
  fragment. `prepare` now writes `set reassemble yes` into the main rule set it
  owns and turns reassembly on in the running pf (policy option
  `reassemble:`, default true; `false` keeps the old text). A main rule set an
  older version wrote is recognised and rewritten; an operator's own file is
  left alone and the service logs a hint.

## [15.2.17] - 2026-12-22

### Added

- Branch coverage for the service and privsep code: `tools/branch_cov.cr` rewrites a copy
  of the tree so every branch records a hit in a shared, file-backed map (children that are
  forked, sandboxed or re-executed write to it too), and `make coverage` runs the specs on
  it and lists the branches no spec reached. With the new specs, branch coverage of
  `services` and `privsep` went from 77.8% to 95.8% when the specs run as root.
- About 30 `*_paths_spec.cr` specs for the paths the old specs missed: hostile names and
  values, limits exactly at and one over, unmanaged objects, kernel errors mapped to declared
  errors, concurrent requests at the limits, malformed frames and descriptors, hostile daemon
  clients and socket paths.
- Fuzzers (`spec/fuzz_support.cr`): `spec/services/fuzz_spec.cr` calls `dispatch` of every
  service handler with generated, mutated and hostile payloads (rpcs and parameter types come
  from the API signature) and checks the contract: an `Outcome` or a `ProtocolError`, no other
  exception, no hang, no leaked descriptor; `spec/privsep/fuzz_wire_spec.cr` does the same for
  `Wire#receive` with damaged messages and real descriptors. `FUZZ_SEED`, `FUZZ_ITERATIONS`,
  `FUZZ_TRACE` and `FUZZ_ROOT` control a run (see the README).
- `Pkg::Database.update_repo(repo)`: refreshes a catalog with no database open.

### Fixed

- `Services::Pkg`: refreshing a catalog while a remote database was open aborted the whole
  process (an assertion in libpkg's `pkg_repo_binary_close`), and the server did that by
  default. `Pkg.ensure(update: true)` and the service now refresh before the database is opened.
- `Privsep::Edge#send_control` leaked the descriptors it was given when the edge was already
  closed.
- `Privsep::Edge` kept the ids of timed-out calls in a list that only shrank when a reply came,
  so a peer that never replied let it grow without bound; it is trimmed when an id is added.
- `Privsep::Daemon` accepted `socket: "/"`, which handed a name containing a slash to
  `bindat`/`connectat`.
- `Services::Sqlite`: a `RETURNING` write cut short by `max_rows` stayed committed while the
  client got `TooLarge`; such writes now run under a savepoint and roll back. `checkpoint`,
  `optimize`, `integrity_check` and `user_version` answer `BadRequest` on a closed session
  instead of using a closed connection.
- `Release::Image`, `Release::Checksum` and `CloudInit::Crypt`: Crystal's `\d` and `\w` match
  Unicode digits and letters, so a version like `１５.２` passed validation and reached URLs
  and file names; the patterns use ASCII classes.

### Changed
- CI: the FreeBSD VM gets 10 GB. The whole suite is one `crystal spec` compile; with the new specs the default 6 GB made the out-of-memory killer end the run right after the summary.

- `RC::Conf` service names (`rc.conf.d` file names, `RcConf` and `RcService` requests) must
  match `[A-Za-z0-9_+-][A-Za-z0-9_.+-]*`. Before, only empty names, `/`, NUL, a leading dot and
  whitespace were refused, so `;`, `$()` or quotes got into a file name.
- `Services::Bhyve::Server` starts guests through a protected `launch` (the specs replace it
  with a fake guest); behaviour is unchanged.

## [15.2.16] - 2026-12-22

### Added

- `Services::Bhyve::Policy` `lifecycle: :adopt | :tied` (`adopt:` still works).
  `:adopt` (default) supervises adopted guests like started ones: one that
  reboots is started again (the machine is saved next to the seed). `:tied`
  stops the guests with the service, and stops those a killed service left
  behind at the next start.

## [15.2.15] - 2026-12-22

### Fixed

- `Services::Bhyve`: the seed directory check compared the owner (a `String`)
  with `0`, so every `start` failed; guests could not start.
- `Services::Bhyve`: `adopt: true` found no guest (a running bhyve sets its
  process title to `bhyve: <name>`). `start` also refuses a guest whose bhyve
  process the service does not know instead of destroying its VM, and the
  service logs when a guest stops.
- `Services::Switch` and `Services::PF`: `Failed` is benign like the other
  services' (a host failure no longer spends the client's error budget).
- `Services::PF` `prepare` loads a main rule set it wrote earlier when pf does
  not run yet.

### Changed

- `Services::Console` `text` returns `\n` line ends without runs of blank
  lines (`Stripper.strip(bytes, normalize: true)`).

## [15.2.14] - 2026-12-22

### Added

- **Four services** with a `Policy`, an nvlist API, a README and a THREAT.md
  each: `Services::Bhyve` (runs guests for an unprivileged manager: builds the
  spec itself, checks the guest's tap, copies the seed image from a descriptor,
  supervises, rctl limits, events, adopts running guests after a restart),
  `Services::Console` (captures guest serial consoles in capability mode: ring
  buffer, log, events, `type`, `login`, history and stripped text),
  `Services::Switch` (a bridge and taps owned by interface description) and
  `Services::PF` (port forwards in one anchor from typed forwards, with the
  fixed NAT and filter rules written by the service).
- `Services::Release::Server.new(file_mode: 0o640)`: the mode of a finished
  image (0o600 by default; only 0o600 and 0o640 are accepted).
- `Services::Zfs` `exists` (behind `List`): a lookup that cannot fail.
- `FreeBSD::PF.anchor_called?(anchor)`, `Privsep.keep_fd(fd)`,
  `SafeFS::LibSafeFS.fchmodat`.

### Changed

- `Services::Zfs` no longer logs `NotFound`, `Exists`, `Denied`, `Invalid` and
  `LimitExceeded` (they describe the client's request); `Busy`, `Failed` and
  unmapped errors are still logged.
- An edge from `Privsep::Daemon.connect` / `Api::Client.connect` no longer ends
  the process when the daemon goes away (or breaks the protocol), also in a
  graph child: the edge is closed, calls raise `PeerGoneError`, `Edge#on_close`
  runs. The "exit on peer loss" rule stays for graph edges.

## [15.2.13] - 2026-12-22

### Added

- `Services::Zfs` operations for a VM manager with snapshots, each behind its
  own `Policy::Op` (the default policy and `ALL_OPERATIONS` are unchanged;
  `Policy::SNAPSHOT_OPERATIONS` enables the group): `rollback` (`-r`),
  `promote`, `destroy_deferred` (`zfs destroy -d`), `clone_snapshot` (clone of
  any snapshot of a managed volume), `snapshots` (name, creation time, `used`,
  `referenced`, clones, `defer_destroy`, managed), `usage` (a dataset or the
  pool of the prefix) and `adopt` (marks an existing volume as managed; in no
  preset).
- A `restart:` process may `talks_to` processes that are not restartable
  (and be called by them). On every start main creates a socket pair per peer
  and hands the ends over the supervision channels (`Edge#send_control` with
  descriptors, `Edge#on_control_fd`); the peer keeps running and serves the new
  edge, the restartable process waits for its edges before it runs. Two
  restartable processes still cannot talk to each other (compile error).

## [15.2.12] - 2026-12-22

### Changed (breaking for code that relied on implicit loading)

- `freebsd/bhyve` no longer loads rctl and cpuset. `Spec#limit` / `#limits`
  and `Guest#rctl` need `require "freebsd/bhyve/rctl"`; `Spec#numa`, `#pin`,
  `#host_cpus` and `Guest#cpuset` need `require "freebsd/bhyve/cpuset"`.
  `freebsd/bhyve/all` loads both.
- `freebsd/netgraph` no longer loads `freebsd/net`. Naming the interface
  `add_eiface`, `create_eiface` and `eiface_pair` create raises
  `ArgumentError` unless `require "freebsd/netgraph/rename"` is there.
  `freebsd/netgraph/all` loads it.
- `freebsd/zfs` no longer loads `freebsd/host`: the swap listing it uses for
  the busy-device check is `freebsd/host/swap` (libc only, so zfs programs no
  longer link libdevstat, libmemstat and libkvm).

## [15.2.11] - 2026-12-21

### Changed (breaking)

- `freebsd/jail` is the core only (create, find, parameters, handles,
  processes, the parameter directives of `Spec`) and no longer loads rctl,
  mount, devfs, cpuset, net, mac, procstat, dummynet, pf, kqueue or rc.
  Features are opt-in files: `freebsd/jail/mount` (`mount*`), `/devfs`
  (`devfs_rules`), `/cpuset` (`cpus`, `Handle#cpuset`), `/net`
  (`vnet_interface`, `route`, `loopback`, `Handle#in_vnet`), `/rctl`
  (`limit`, `Handle#rctl`), `/mac` (`mac_do`), `/procstat`
  (`Handle#processes`), `/throttle` (`Handle#throttle`), `/kqueue`
  (`Kqueue#watch_jail`), `/rc` (rc scripts in a jail). `require
  "freebsd/jail/all"` loads everything, as `freebsd/jail` did before.
  This also corrects 15.2.10: the kqueue and rc bridges now come with
  `freebsd/jail/kqueue` and `freebsd/jail/rc`, not with `freebsd/jail`.
- `freebsd/oci` loads `freebsd/jail/all`.

## [15.2.10] - 2026-12-21

### Changed (breaking for code that relied on implicit loading)

- Modules no longer load heavier modules they only integrate with. The
  integration is there once you also require the other module:
  - `freebsd/kqueue` no longer loads `freebsd/jail`; `Kqueue#watch_jail` and
    `#watch_jail_descriptor` come with `require "freebsd/jail"`.
  - `freebsd/rc` no longer loads `freebsd/jail`; `RC::Service`'s `jail:` takes
    any `RC::Target`, which `Jail::Handle` is once `freebsd/jail` is required.
  - `freebsd/procstat` no longer loads `freebsd/rctl`; `Procstat::Process#rctl`
    needs `require "freebsd/procstat/rctl"` (also loaded by `freebsd/jail`).
  - `freebsd/host` no longer loads `freebsd/procstat`; `Host::ProcessSampler`
    needs `require "freebsd/host/process"`.
  - `freebsd/devd` no longer loads `freebsd/rctl`; `Devd::RctlEvent` and
    `#each_rctl` need `require "freebsd/devd/rctl"`.
  - `freebsd/sandbox` no longer compiles the HTTP client and OpenSSL; the
    `tls_context` directive, `Sandbox.prime_tls_context!` and
    `.http_client_builder` need `require "freebsd/sandbox/tls"`.
  - `freebsd/services/pkg` no longer loads `freebsd/jail`; a jail target needs
    `require "freebsd/jail"` (a clear error is raised otherwise).

### Added

- `spec/require_policy_spec.cr` guards the module layering: it checks which
  modules a bare require pulls in. See "Module layering" in the README.

## [15.2.9] - 2026-12-21

### Fixed

- Restarted `restart:` processes no longer stay zombies under the spawner. The kernel only reaps the
  zombie of a `pdfork`ed child once its parent calls `waitpid(2)`, which a process that only holds
  descriptors never does; `pdfork` now passes `PD_NOWAITPID` (`Capsicum.pdfork(nowaitpid: true)`, the
  default, and the spawner), so the zombie is reaped when the last process descriptor closes. The spawner
  also resets an inherited, ignored `SIGCHLD` to the default.
- `bind` listeners get the data-transfer rights by default (`read`, `write`, `shutdown`, `getpeername`,
  `setsockopt` besides accept/event): a socket returned by `accept` carries the listener's rights, so the
  accepted connection failed with `ENOTCAPABLE` on its first read. A `rights:` list also decides what
  accepted connections may do (documented).

## [15.2.8] - 2026-12-21

### Security

- The restart spawner (SVC-1b) enforces limits of its own instead of trusting main: one live instance per
  restartable process (it keeps a process descriptor of what it started and refuses while that runs) and a
  rate limit (no second start sooner than the process's lower `backoff:` bound). A compromised main can no
  longer make it fork in a loop or pile up copies. `Spawner.request` raises `SpawnRefusedError` on refusal;
  main's own restart loop retries.

## [15.2.7] - 2026-12-21

### Changed

- Restartable graph processes (`restart:`) are now started by a small privileged **spawner** process,
  forked before anything else while the program still has its starting rights. Main can be sandboxed and
  unprivileged (`user`, `jail`, capability mode); the compile-time restriction to an unsandboxed main is
  gone. A restarted process still gets root's rights for its own `bind`/`open`/`user`/`chroot`. The spawner
  only starts the declared processes with the declared arguments, ends with main, and the group stops if it
  dies. A restartable process still talks to main only.

## [15.2.6] - 2026-12-21

### Added

- `Sandbox.define`: `process :name, restart: :on_failure | :always, backoff: min..max` makes a graph
  process restartable. Main keeps running when it dies or traps, reaps it, reports a
  `Privsep::Graph::ChildExit` to `Graph.on_exit` and starts it again by re-executing the program
  (fresh image, the edge to main inherited as descriptor 3). Clients of the process keep working
  (`PeerRestartingError`, a `PeerGoneError`, while it is down). Restartable processes talk to main only;
  main must declare `sandbox false` (compile-time checks). Default stays `restart: :never`.
- `run { … }` process directive: a process that runs code (a web server) instead of serving an Api;
  `serves` is optional.
- `daemonize pidfile:, log:` directive (flag `--daemonize` by default): detaches in the outermost
  `main_user_code` frame with plain libc calls, hides the flag from `ARGV`, returns in the parent only
  after the pidfile is written.
- Docs and specs for `talks_to :main` from a child, `bind` values from configuration and the inherited
  stdout/stderr of graph processes.

## [15.2.5] - 2026-12-21

### Changed

- Helper and graph process titles follow libcasper: `<progname>: <name>` (`setproctitle("%s", name)`),
  instead of the hand-built `<progname>.<name>` of 15.2.4.

## [15.2.4] - 2026-12-21

### Fixed

- Privsep `service`: descriptors received by a handler or an event callback are wrapped as blocking, so a
  device (a zvol, a tty) no longer fails with ENOTTY from Crystal's `fcntl(O_NONBLOCK)`.
- Helper process titles no longer start with a blank (`setproctitle("-%s", ...)`).

## [15.2.3] - 2026-12-21

### Fixed

- `Crypt.hash?` accepts the whole crypt(3) salt alphabet (`.` and `/`) and `rounds=N`, so about
  one `Crypt.sha512` hash in 32 is no longer rejected as plaintext by `CloudInit`.
- Privsep: an empty `Bytes` crosses a connection (as an empty nested nvlist, libnv has no
  zero-length binary).
- Privsep: `Codec`/`Fields` support `Tuple`.
- Privsep `service`: the generated request/response/event records are named `Rpc<Name>Request`,
  `Rpc<Name>Response` and `Rpc<Name>Event`, so an rpc `create` no longer shadows a user type
  `CreateRequest`. (Only code that named the generated types directly is affected.)
- The API-mismatch trap message says that one side runs an older build.

## [15.2.2] - 2026-12-21

### Added

- `freebsd/services/sqlite/db`: a crystal-db driver (`freebsd-sqlite://`) for the SQLite service, so
  `DB.open`, pooling, `query_each` and `transaction` work against the confined process, in ad-hoc SQL
  mode or with named statements and streaming cursors.

## [15.2.1] - 2026-12-21

### Added

- `src/freebsd/services/README.md`: an index of the ten service processes (what each does, how it is
  confined, how to run it from `Sandbox.define` or as a `Privsep::Daemon`), linked from the main README.

## [15.2.0] - 2026-12-21

The library now follows FreeBSD 15.2 (CI runs on 15.2; the version number tracks the FreeBSD
release). This release finishes the security work started in 15.1.43 and makes the safe behaviour
the default wherever it had been kept opt-in for compatibility. **Several changes are not
backwards compatible**: each is listed under Breaking with its opt-out. `THREAT.md` has the threat
model; each module has a `THREAT.md` next to its README with its findings and controls (99 of the
115 reviewed findings are fixed, 10 partly fixed, 4 accepted with a documented reason, 2 not
applicable).

### Breaking

- **Jail commands.** `Jail::Handle#spawn`/`run`/`fork` start the command with a cleared environment
  (PATH, HOME=/, TERM plus `env:`); `clear_env: false` restores the inherited environment. `fork`
  gained `env:` and `clear_env:`.
- **Path forms follow no symlink by default.** `ACL.get/get?/set/delete/extended?`, `ExtAttr.*`,
  `FileFlags.get/set/add/remove/modify/change` and `Kqueue#watch_vnode(path)` default to
  `follow: false` (they act on the link itself, or raise); pass `follow: true` for the target. For
  an untrusted tree open once with `SafeFS.open_beneath` and use the descriptor forms.
- **Casper `FileArgs`** opens declared paths with `O_NOFOLLOW`; a declared symlink needs
  `follow_symlinks: true` (it applies to the whole declaration: put `/etc/localtime` style links in a
  separate service).
- **`Sandbox.define` closes the inherited descriptors before `cap_enter` by default**
  (`close_inherited false` opts out, `close_inherited keep: [...]` spares some). The audit helper
  prefixes client text with `sandbox-client: ` and starts every record with a helper-written token
  carrying the kernel-derived pid.
- **pf has no long-lived `/dev/pf` descriptor**: each operation opens and closes it,
  `PF.with_device { }` batches, transactions hold one for their duration, `PF.close` is a no-op. A
  process that drops privileges and then calls pf now fails with EACCES: do the pf work first.
- **`Pkg.init`, `Pkg.init!` and `Pkg.ensure` clear libpkg-influencing environment variables**
  (`PKG_*`, `SSL_*`, `REPOS_DIR`, `PACKAGESITE`, `ASSUME_ALWAYS_YES`, `ABI`, `ALTABI`, `OSVERSION`,
  `IGNORE_OSVERSION`, `REPO_AUTOUPDATE`); proxy variables stay; `env_passthrough: [...]` or
  `sanitize_env: false`.
- **Cloud-init refuses plain-text passwords and private host keys**: `plain_text_passwd`, a non-hash
  `passwd:` or `chpasswd` password raise `PlaintextPasswordError`, an `ssh_keys` entry named `*_private`
  raises `PrivateKeyError`; opt in with `allow_plaintext_passwords = true` / `allow_private_keys = true`
  (or hash with `Crypt.sha512`).
- **`Unbound::Config#option` refuses names that load files or code, change identity or paths, or weaken
  DNSSEC** (`include`, `module-config`, `python-script`, `chroot`, `directory`, `control-*`, `*-file`,
  `*-key`, ...); `unsafe: true` allows one. The list comes from the unbound.conf(5) option names as
  known to the author; the man page was not installed on the host it was written on, so review it.
- **`Net.create(kind)` / `Net.clone` accept only the interface kinds in `Net::KNOWN_KINDS`**;
  `unknown_kind: true` for others.
- **`RC::Service` refuses to run a script of a non-host `root:` in a chroot** (`RC::UntrustedRootError`)
  unless `trusted_root: true`; `jail:` and root `/` are unchanged.
- **Privsep frames are zeroed after use** (request, reply and event payloads, and the handler's
  `payload` after it returns): a handler must not keep the `Bytes` it is given.
- **`Net::Vnet.open` / `Net.in_vnet`** need `-D without_mt`; netlink requests wait through the event
  loop (up to 10 ms late) instead of blocking the thread.
- **`Pool.create`** raises `BusyError` for a device that is a mount source or active swap (or whose
  partition parent or child is), in addition to a ZFS label; `force: true` overrides.
- `add_user(create_home: true)` removes the home, account and group it created when a later step fails.
- **Privsep wire version 2.** Edges speak pure libnv nvlist messages (what `nvlist_send`/`nvlist_recv`
  produce), so a C client using libnv can talk to a service; the frame header became the keys `_kind`,
  `_id`, `_op`, `_process`, `_api`, `_wire`. Ops are names (`String`), not numbers: `Dispatcher#dispatch`,
  `Edge#call`/`emit`/`send_control` and the event/control blocks take the rpc or event name. A raw
  `Edge#call` payload must be a packed nvlist or empty. `max_frame` bounds the whole message. The receiver
  reads libnv's header itself and checks size and descriptor count before allocating (libnv's own
  `nvlist_recv` allocates what the header says). Old and new peers do not talk to each other.
- **`Privsep.service` is namespace-aware** (declare it inside a module; types in signatures are relative to
  it). Record types passed over the wire include `FreeBSD::Privsep::Fields` (signed and unsigned ints,
  Float64, Bool, String, Bytes, enums by member name, Time, `Array(T)`, `Hash(String, T)`, nested records,
  nilable of all of them; element count capped at 65536); `NVList::Serializable` records still work but
  support fewer field types.
- **`serves Api, with: Handler`** takes `args: {...}`, a factory proc, or a per-edge factory
  `->(edge : Privsep::Edge) { Handler.new(edge) }`; a graph process can be `sandbox false` (privileged, no
  `cap_enter`, announced on stderr); `error Name, ..., benign: true` does not spend the error budget.
- **From 15.1.43, restated:** secure defaults with opt-outs for files (`SymlinkError`), `Users`,
  `PF.flush(anchor)`, `ZFS.receive`/`Pool.import`, OCI `Policy`, Casper services, `Kld.load`, `Reaper`
  and more: see the 15.1.43 entry.

### Added

- **Service processes** (`require "freebsd/services"`, or one by one): `Services::Archive`, `Release`,
  `CloudInit`, `RcConf`, `RcService`, `Host`, `Unbound`, `Zfs`, `Pkg` and `Sqlite`. Each is a privsep service
  with an nvlist-only API, deny-all defaults, narrow-only limits where it makes sense, a README and a
  `THREAT.md`; sandboxed with Capsicum where the work allows it, root or unprivileged without `cap_enter`
  where it does not (rc_service, zfs, pkg, release, host). The SQLite service works in WAL mode inside
  capability mode (named statements, or ad-hoc SQL behind an authorizer; one session per client edge,
  rolled back on disconnect).
- `Privsep::Daemon.run` and `Api::Client.connect`: a service as a standalone daemon on a Unix socket (peer
  uid/gid allow-lists checked before the handshake, client cap, per-client limits);
  `Privsep::Allow`, `NameList`, `NumberList` for narrow-only allow-lists; `Edge#credentials`;
  `on_edge_opened` / `on_edge_closed`.
- `SafeFS` descriptor-rooted variants (`write_file_at`, `read_file_at`, `remove_tree_at`, `list_at`, ...),
  `CloudInit.rearm_at`, `RC::Conf::Roots`, `Unbound::Control.at` / `.connected`, `Archive::Reader`
  `filters:`, Release `url_check:` and `download_file_at`.
- `SafeFS.open_beneath`: open once below a root without following the last component, for the
  descriptor forms of `ACL`, `ExtAttr`, `FileFlags`.
- `Capsicum.open_descriptors`, `Capsicum.close_inherited` and the `close_inherited:`/`keep:` options of
  `Capsicum.sandbox!`; `Seed#with_image`, `Seed.wipe`; `Privsep.wipe`; `PF.with_device`;
  `RC::UntrustedRootError`, `CloudInit::PlaintextPasswordError`, `CloudInit::PrivateKeyError`,
  `Unbound::UnsafeOptionError`.

### Changed

- `THREAT.md` is split: the root file keeps the threat model, the shared rules, the index of all
  findings and the issues that span modules; each module has a `THREAT.md` next to its README.
- Key buffers (`WireGuard::Key`, `Ovpn::KeyDirection`) and secret frames are wiped where they are
  `Bytes`; Crystal Strings cannot be wiped and the documentation says so.

## [15.1.43] - 2026-12-21

Security hardening release. `THREAT.md` is new: the threat model, 115 review findings
(1 high, 28 medium, 61 low, 25 info) and, for each, the control that now exists, its
test, and what remains. 87 are fixed, 20 partly fixed, 6 accepted (documented), 2 not
applicable. Several secure defaults change behaviour; each has an opt-out, listed below.

### Added

- `FreeBSD::SafeFS`: symlink-safe, descriptor-based file operations (`write_file`, `read_file`,
  `remove_tree`, `mkdir_p`, `with_parent`) that stay below a root and never follow the last component.
- `Privdrop::NotDroppedError`, `Procctl::NotReaperError`, `Audit::CommitError`, `Devd::LineTooLongError`,
  `Devfs::RestoreError`, `OCI::PolicyError` and `OCI::Policy`, `Netlink::InvalidError`, and many
  more specific validation errors (NUL bytes, `..`, out-of-range values) across modules.

### Fixed

- `CloudInit.rearm` followed symlinks in a guest-controlled mounted root, so a guest could make the
  host delete or truncate host files (high). It now works through `SafeFS` and stops on a link that
  leaves the root.
- `Users#delete_user(remove_home: true)` could delete outside the home (name `..`, non-canonical homes).
- `Pkg::Event` kinds and payload offsets did not match pkg.h (wrong values, wild pointers).
- The BSM exec-args/env token allocated a count taken from the file before reading (out-of-memory abort).
- Kernel-facing strings with an embedded NUL were silently truncated in pf, netlink, sysctl, kld and
  others; they now raise.
- The privileged netlink, netgraph, dummynet and jail launcher descriptors leaked into exec'd children
  (now close-on-exec), the audit helper leaked a descriptor per failed request, and a malformed
  supervisor frame silently stopped supervision.
- `Privdrop.drop` now checks its result; `Privdrop::Env.scrub` removes the whole `LD_*` family.
- The release downloader accepted https to http redirects, had no size cap and a predictable `.part`
  file; libarchive could run external decompressors from `PATH` on untrusted input.

### Changed (behaviour that can break callers)

- **Files.** `AtomicFile.write_if_changed` raises `SafeFS::SymlinkError` for a symlink at the target
  (`follow_symlinks: true` resolves a trusted host path once), `NotRegularError` for a non-regular file,
  creates new files 0600 then sets the mode, `fsync`s, and raises when `fchown` fails. Same for
  `Fstab::Table#write` (also refuses blanks, `#`, `,` and control bytes in vfstype/options),
  `Kenv::LoaderConf`, `Seed#write_file` (now mode 0600), `Image#extract` / `Image.decompress`
  (`follow_symlinks: true` restores the old behaviour). Below a non-host `root:`, `RC`, `Users` and
  `CloudInit` refuse any symlink; files above 4 MiB (rc.conf) / 1 MiB (rc scripts) are refused.
- **Users.** Homes must be plain absolute paths; uid or gid 0 needs `allow_zero_id: true`; `password:`
  must be `*`, a `*LOCKED*` form or a crypt hash (empty needs `allow_empty_password: true`);
  `change_password` uses 100000 SHA-512 rounds; `User#inspect` hides the hash.
- **pf.** `PF.flush(anchor)` needs the anchor (`""` needs `main: true`); anchor names with empty, `.`
  or `..` components or a leading/trailing `/` raise; list reads are capped.
- **ZFS.** `ZFS.receive` no longer mounts and ignores the stream's mountpoint/sharing/jailed properties
  and forces setuid/devices off unless `trusted_stream: true`; `Pool.import` without `altroot:` does not
  mount (`mount: true` needs `altroot:` or `trusted: true`), sets `cachefile=none` and mounts nosuid;
  `Pool.create` raises `BusyError` for a device with another pool's label (`force: true`).
- **OCI.** `OCI.convert` and `Runtime.new` default to `Policy.default` and raise `PolicyError` for bind
  sources outside the bundle, `allow.*`, devfs ruleset 0 or custom rules/devices, host interfaces, a
  parent jail or fixed jid; bind mounts are `nosuid`. Use `Policy.new(...)` or `Policy.trusted`.
  config.json must be a regular file up to 4 MiB; the state root must be owned by the runtime and not
  group/other writable.
- **Jails.** `Handle#spawn/run/fork` run in a new session (`new_session: false` opts out) and no longer
  pass descriptors above 2 that lack close-on-exec. bhyve VM names starting with `-` are refused; the
  VNC password goes through a 0600 file.
- **Sandboxing.** Casper `sysctl`, `pwd` and `grp` services and the Sandbox directives of the same name
  fail closed (narrow them, or `unrestricted: true`). The audit helper takes the subject's identity from
  the kernel and accepts only event numbers 32768..65535 unless `events:` is given. `Helper::Server`
  rejects requests above 256 bytes of op or 1 MiB of payload (`max_payload=`). The Sandbox `open`
  directive limits rights to what the open mode needs; `FileArgs` descriptors are read-only by default;
  `Capsicum.pdfork` defaults to `cloexec: true`; received descriptors are closed after the handler.
- **Net.** `Ovpn::Device#new_key` with cipher `none` needs `allow_none: true`; WireGuard key files
  readable by others, owned by someone else or symlinked are refused (`check_permissions: false` skips
  the mode check); `IPAddress.new` validates length, family and prefix; a netgraph request without a
  reply raises after 30 s (`reply_timeout`); netlink replies are bounded by a deadline.
  `Net.in_vnet` needs `-D without_mt`.
- **System.** `Reaper.kill`, `terminate_all`, `reap` and `pids` raise `NotReaperError` unless the caller
  is a reaper; `Kld.load` accepts only plain module names (`path: true` for a file); `Audit::Event.write`
  raises `CommitError` when the record cannot be committed; `Kqueue#watch_vnode(path)` opens
  non-blocking and refuses special files unless `special: true`; devd closes the connection on a line
  over 64 KiB; `Sysctl.set` terminates strings with NUL and rejects embedded NUL.
- **Packages and images.** `Archive::Reader` no longer decompresses lzop, grzip or lrzip; `Pkg::Event::Kind`
  values follow pkg.h (`PkgFetchBegin` was missing); `Pkg.bootstrap!` runs with a cleared environment
  (`env_passthrough:`); `Unbound::Control` over TCP without TLS needs `insecure: true`, with TLS it checks the
  hostname; the downloader caps bodies (16 GiB image, 1 MiB checksum file) and refuses https to http.
- Handle finalizers of ZFS and BE objects no longer close handles in multi-threaded builds; call `close`.
- CI: the specs workflow has `permissions: contents: read` and all actions are pinned to commit SHAs.

## [15.1.42] - 2026-12-21

### Added

Roadmap items 14-26 (IDEA.md):

- `FreeBSD::Net`: VXLAN endpoints (vxlan(4)) with `vxlan_*` directives in
  `Net.create`, `update` and jail `vnet_interface` blocks, `Interface#vxlan`
  read-back and static forwarding-table entries; interface groups
  (`add_group`, `remove_group`, `groups`, `Net.group_members`, `Net.groups`,
  `group` in the create block); pfsync(4) (`Net.create(:pfsync)` configures
  `pfsync0`, which the kernel creates when the module loads; `syncdev`,
  `syncpeer`, `maxupd`, `defer`, `PfSync.stats`); and the OpenVPN DCO data
  channel (ovpn(4): peers, keys, keepalive, stats, notifications).
- `FreeBSD::BE` (`freebsd/be`): ZFS boot environments over libbe(3), like bectl(8).
- `FreeBSD::Fstab`, `FreeBSD::ACL`, `FreeBSD::ExtAttr`, `FreeBSD::FileFlags`:
  fstab(5) parsing and atomic editing, NFSv4 and POSIX.1e ACLs, extended
  attributes and file flags.
- `FreeBSD::Kqueue`: kqueue event source (process exit/fork/exec/track,
  signals, vnodes, timers, jails, user events) that waits without blocking
  other fibers; `FreeBSD::Inotify`: inotify(2) on FreeBSD 15, including
  watches relative to a directory descriptor in capability mode (adds
  `Capsicum::Capability::Right::InotifyAdd` / `InotifyRm`).
- `FreeBSD::Procctl`: procctl(2) controls (parent-death signal, no-new-privs,
  ASLR, PROT_MAX, stack gap, trap on capability violation, tracing, W^X) and
  `Procctl::Reaper` (`supervise`, `terminate_all`) for init-style cleanup;
  `FreeBSD::Kenv`: kenv(2) get/set/unset/dump and `Kenv::LoaderConf`.
- `FreeBSD::Users`: users, groups and login classes without pw(8).
- `FreeBSD::OCI`: OCI runtime-spec bundles as jails, with typed warnings and
  a create/start/kill/delete lifecycle.
- `FreeBSD::Host`: `Host.disks` (per-disk I/O rates, libdevstat),
  `Host.memory_zones` (UMA zones, libmemstat) and `Host.swap_devices`.

### Changed

- CI runs the specs on FreeBSD 15.2 (was 15.1) and installs `pkgconf`, linked
  into `/usr/bin` because the specs run the Crystal compiler with a scrubbed
  `PATH`.

### Fixed

- `Capsicum::ProcessDescriptor#wait` raised `SystemError` ("kevent wait:
  EINTR") when a signal interrupted it; it now retries with the remaining
  timeout.
- `Net.create(:pfsync)` configures the `pfsync0` that the kernel creates when
  the module loads, instead of failing on a second clone.

### Notes

- Kqueue and inotify wait with `poll(2)` and a fiber sleep of at most 10 ms
  (`FiberPoll`): Crystal 1.21's event loop registers a write filter that kqueue
  and inotify descriptors reject.
- libbe keeps what boots in its handle: `BE::Handle#activate` and `#deactivate`
  start libbe again so that listings and `nextboot_name` are current.
- Not exercised against a real system: `BE` on the running system's pool
  (the specs use a file-backed pool), the OCI `freebsd` config section
  (implemented from the ocijail binary's strings), kernel memory zones on
  hosts where libmemstat hangs in a jail.

## [15.1.41] - 2026-12-20

### Added

Host and guest provisioning (IDEA.md items 27-35):

- `FreeBSD::AtomicFile.write_if_changed`: write a file only when its content
  differs (temp file and rename, mode and owner kept); used by the modules below.
- `FreeBSD::RC` (`freebsd/rc`): `RC::Conf` reads and writes rc.conf and
  rc.conf.d files with sysrc semantics (change detection, atomic write, mode
  kept, root prefix for jails and mounted disks, sysrc quoting, never
  evaluates sh) and `RC::Service` drives rc scripts like service(8)
  (`exists?`, `enabled?`, `running?`, `start`/`stop`/`restart`/`reload` and the
  `one*` forms, optional jail or chroot, typed `CommandError` with exit status
  and output). `require "freebsd/rc"` loads the jail module.
- `FreeBSD::Host` (`freebsd/host`): memory and swap, CPU usage as percent since
  the previous call in total and per CPU (`Host.cpu` / `CpuSampler#sample`),
  `Host.load`, `uptime`, `boot_time`, `ncpu`, and per-process %cpu and RSS
  through `ProcessSampler` instead of `ps`. Unprivileged.
- `FreeBSD::Unbound` (`freebsd/unbound`): unbound.conf rendering (`Config`,
  `Zone`, `ForwardZone`, `StubZone`, `Record`), the remote-control protocol
  (`Control`: `local_data[s]`, `local_zone`, `reload`, `status`,
  `list_local_data`) over local-unbound's socket, `reverse_name` / `ptr_zone`,
  and `Zone#persist` so live and durable records cannot drift.
- `FreeBSD::Archive` (`freebsd/archive`): libarchive binding. `Reader` streams
  entries and data from any `IO` (tar, cpio, zip, ISO 9660; xz, zstd, gzip,
  bzip2 detected), `Reader.decompress` is `xz -dc` as an `IO`. `Writer` writes
  tar, cpio, zip and ISO 9660 (volume id, Rock Ridge, Joliet).
- `FreeBSD::Release` (`freebsd/release`): VM image names and URLs (releases,
  STABLE/CURRENT snapshots, architectures, ufs/zfs, raw/qcow2/vhd/vmdk), HTTP(S)
  download with redirects, resume (`.part`), progress and timeouts, BSD CHECKSUM
  parsing with streamed SHA-256/512 verification, and xz extraction into a file
  or device. The VM-IMAGES checksum files are unsigned: TLS is the only
  authenticity check.
- `FreeBSD::CloudInit` (`freebsd/cloud_init`) and `FreeBSD::Crypt`: NoCloud seed
  ISO (`cidata`, Rock Ridge `meta-data` / `user-data` / `network-config`) built
  in memory, typed `UserData` / `MetaData` / `NetworkConfig` serialised with std
  YAML using the keys of /usr/libexec/nuageinit (with warnings for ignored
  ones), `Crypt.sha512`, and `CloudInit.rearm` for cloned disks.
- ZFS templates and clone lifecycle: `ZFS::Template` (create, fill, snapshot,
  clone with optional size, cleanup on failure), `Volume#dependents`,
  `#release_dependents` (promote with a name-clash check), `#rollback_blockers`,
  `#grow_to` (never shrinks), `#wait_device`, `Snapshot#pending_delete?` and
  `ZFS::TimeoutError`.
- `FreeBSD::Pkg.ensure(names)`: install the missing packages (catalog update
  first, event block for progress), plus `Pkg.bootstrap_needed?` /
  `Pkg.bootstrap!` for hosts that only have the base pkg stub.

## [15.1.40] - 2026-12-16

### Added

- `FreeBSD::Jail::Handle#throttle` / `#throttle?` / `#unthrottle`: limit
  a jail's download and upload bandwidth (plus delay, packet loss, queue
  size) with two dummynet pipes, which pf `match` rules in the anchor
  `throttle/<jail>` pick on the host side of a VNET jail's epairs or by
  the jail's addresses. Optional rctl limits: `cpu` (pcpu, deny) and
  `read_bps` / `write_bps` / `read_iops` / `write_iops` (throttle).
  `Jail::Throttle.find` / `.all` / `.remove` work by jail name, including
  for jails that are gone. `require "freebsd/jail"` now also loads
  `freebsd/pf` and `freebsd/dummynet`.
- `examples/dummynet/throttle_jail.cr` uses `throttle`; a root spec runs it
  in CI and checks the measured rates.

### Fixed

- `FreeBSD::Netlink` on non-FreeBSD platforms raised with
  `Errno::ENOTSUP`, which does not exist on Linux, so code reaching it did
  not compile there; it now uses `Errno::EOPNOTSUPP`.

## [15.1.39] - 2026-12-16

### Added

- `FreeBSD::Dummynet` (`require "freebsd/dummynet"`): dummynet(4) traffic
  shaping like dnctl(8). `configure_pipe` (bandwidth, delay, burst, queue
  size in packets or bytes, packet loss, masks, RED/GRED, CoDel/PIE,
  ECN, `noerror`), `configure_queue` (weight, lmax, priority, masks),
  `configure_scheduler` (WF2Q+, FIFO, QFQ, RR, PRIO, FQ-CoDel and FQ-PIE
  with their parameters, masks, link), `pipes` / `queues` /
  `schedulers` with per-flow counters, `delete_pipe` / `delete_queue` /
  `delete_scheduler`, `flush` and `available?`.
- pf: `dnpipe` / `dnqueue` on filter rules (`{pipe, reply}` for the reply
  direction) and on Ethernet rules, read back as `Rule#dummynet` /
  `EtherRule#dummynet` (`DummynetTarget`) and printed like pfctl.

## [15.1.38] - 2026-12-16

### Added

- Jail events: `Handle#watch` and `Jail.watch` return a `Watcher`
  (kqueue `EVFILT_JAILDESC` / `EVFILT_JAIL`) that reports parameter
  changes, attached processes (pid), new child jails (jid) and removal.
- ZFS bookmarks: `Snapshot#bookmark`, `Dataset#bookmarks`,
  `ZFS.bookmark` (also several atomically, or copying a bookmark),
  `ZFS.bookmark!`, `Bookmark#destroy`, `ZFS.destroy_bookmarks`
  (libzfs_core).
- ZFS channel programs: `ZFS.program` runs a Lua program in the kernel
  (`zfs program`, `-n` with `sync: false`), with instruction and memory
  limits; results come back as `ZFS::NvValue`, errors as `ProgramError`.
- ZFS pool events: `ZFS.events` streams the kernel event log (`zpool
  events`, following with `each(follow: true)`), `ZFS.clear_events`.
- Bridge VLAN filtering (FreeBSD 15): `configure_bridge_vlans`
  (`vlanfilter`, `defuntagged`, `defqinq`), `configure_member_vlans`
  (untagged PVID, tagged sets, Q-in-Q, tag protocol),
  `bridge_member_vlans`, and `vlan_filtering` / `member_vlans` in the
  interface DSL. `BridgeMember` gained `pvid` and `vlan_protocol`.
- ARP and NDP tables: `Net.neighbors`, `Net.neighbor?`,
  `Net.add_neighbor` (static, proxy) and `Net.delete_neighbor`
  (rtnetlink `RTM_*NEIGH`).
- Nexthop objects: `Net.add_nexthop` (gateway; blackhole where the
  kernel allows it: 15.1's `newnhop()` rejects blackhole nexthops),
  `Net.add_nexthop_group` (weighted multipath), `Net.nexthops` (also the
  kernel's own), `Net.nexthop?`, `Net.delete_nexthop`, and
  `add_route(..., nexthop:)` with `Route#nexthop_id`.
- `Net.monitor` watches route, ARP/NDP and nexthop changes (rtnetlink
  multicast groups, like `route monitor`).
- pf: `nat-to`, `rdr-to` and `af-to` (NAT64 / NAT46) on pass and match
  rules (`nat_to:`, `rdr_to:`, `af_to:` in the DSL; `Rule#nat_pool`,
  `#rdr_pool`, `#af_to`).
- pf Ethernet rules: `ether :pass|:block|:match` in `PF.load`
  (`EtherRule`, MAC addresses with masks, l3 addresses, tags,
  `bridge-to`), read back with `PF.ether_rules`.
- pf source nodes: `PF.source_nodes` (`pfctl -sS`) and
  `PF.kill_source_nodes` (`pfctl -K`).
- Netgraph data hooks: `DataHook.connect` / `DataHook.mkpeer` give this
  process its own socket node to send and receive packets through
  (`NgSendData`, fiber-friendly receive with timeouts).
- Netgraph typed nodes: `Vlan` (filters, eifaces per VLAN), `Nat`
  (alias address, mode, port and address redirects, libalias info) and
  `KSocket` (bind, connect, listen, addresses), plus `Netgraph.parse` for
  any text reply.

### Changed

- pf rules are loaded and read through pf's netlink interface
  (`PFNL_CMD_ADDRULE`, `PFNL_CMD_GETRULE`) instead of the nvlist ioctls,
  which cannot carry the `nat-to` pool or `af-to`. Errors name
  `PFNL_CMD_ADDRULE` instead of `DIOCADDRULENV`.
- Netlink requests give up after 30 seconds without a reply
  (`Errno::ETIMEDOUT`) instead of waiting forever.

### Fixed

- `Netgraph::Node#msg` cut text replies to the length of the binary
  reply (libnetgraph keeps the binary message's header), so long replies
  such as `gettable` or `getpeername` came back truncated.

## [15.1.37] - 2026-12-14

### Added

- bhyve spec directives: `numa` (guest NUMA domains, `-n`, with a host
  domainset policy), `tpm` (swtpm or pass-through TPM 2.0), `fw_cfg`
  items (`-f`) and `fw_cfg_interface`, `smbios` (bios / system / board /
  chassis identity), `ahci` (several drives on one controller), disk
  `serial:` (and `model:`, `revision:`, `rpm:` for AHCI), `memory_disk`
  (RAM-backed NVMe), network `mtu:`, `virtio_console` (named ports on
  UNIX sockets), `input` (virtio-input), `scsi` (virtio-scsi on ctl(4)),
  `audio` (hda), `passthru` by ppt(4) name with `rom:`, and the switches
  `guest_memory_in_core`, `strict_io`, `verbose_msr`, `mptable`,
  `virtio_msix`, `enable_pci_bars`, `keyboard_layout`, `pc_testdev`.
- `Bhyve::VM#vcpu` / `#vcpus` return a `Bhyve::Vcpu`: registers
  (`vcpu[:rip]`, `vcpu[:rax] = …`, `vcpu[:pdpte0]?`, `#registers` with those
  the CPU offers), segment descriptors,
  capabilities (`#capabilities`, `#set_capability`), x2APIC mode, NMI
  injection, and suspending / resuming one vCPU for a debugger (like
  bhyvectl `--cpu`).
- `Bhyve::VM#memory_segments` and `#memory_map` (bhyvectl `--get-memseg`
  / `--get-memmap`), `#read_memory` / `#write_memory` (guest physical
  memory), `#setup_memory`, `#wired?`, `#debug_cpus`, `#suspend_cpus` /
  `#resume_cpus`, `#rtc_nvram` / `#set_rtc_nvram`, `#unassign_pptdev`
  and `#reinit`.
- `Bhyve.run` starts a spec and starts it again whenever the guest
  reboots (like vm-bhyve), returning why it stopped for good.

### Fixed

- The bhyve README's `pci "virtio-console"` example used settings bhyve
  ignores; `pci` takes bhyve_config(5) names (`port.0.name`), and
  `virtio_console` builds them.

## [15.1.36] - 2026-12-14

### Added

- `FreeBSD::Kld` (`require "freebsd/kld"`) for the kernel linker (kld(4)),
  like kldstat(8) / kldload(8) / kldunload(8): `files` / `each_file`,
  `find` / `find?` by name and `file` / `file?` by id (`LinkerFile` with
  id, name, path, refs, address, size and kldstat-style `to_s`);
  `modules`, `module` / `module?` and `LinkerFile#modules`
  (`KernelModule` with its file); `loaded?` (a loaded file or a module of
  that name, so built-in drivers count); `load`, `ensure_loaded`
  (`kldload -n`) and `unload` (`force:` for `kldunload -f`); `symbol` /
  `symbol?` (kldsym(2)). Errors: `NotFoundError`, `AlreadyLoadedError`,
  `PermissionError`, `BusyError`, `InvalidError`.

### Changed

- `Net.create`, `Netgraph.ether`, `MAC.load` / `MAC.loaded?` and
  `Bhyve.available?` use `FreeBSD::Kld` instead of their own `kldload`
  bindings and sysctl probes. `MAC.loaded?` now asks the kernel linker,
  so a policy built into the kernel counts as loaded.

## [15.1.35] - 2026-12-14

### Added

- `FreeBSD::Procstat` (`require "freebsd/procstat"`) over libprocstat(3)
  and the `kern.proc` sysctls: `Procstat.processes(user:, jail:)`,
  `process(pid)` / `process?`, `current`, `children`; `Process` snapshots
  with ids, command, state, sizes, CPU time and percentage, start time,
  tty and `rusage`; `threads`, `arguments`, `environment`, `executable`,
  `files` (`OpenFile` with socket addresses, vnode details and Capsicum
  rights), `cwd`, `memory_map`, `limits`, `limit_usage`, `umask`,
  `osrel`, `all_groups`, and `rctl` (the process as an rctl subject).
  `Jail::Handle#processes` lists the processes in a jail.
- `Capsicum::Capability::Rights#to_a` lists the named rights in a set.

## [15.1.34] - 2026-12-14

### Added

- Reading audit records in `FreeBSD::Audit`: `Audit::Trail` parses BSM
  records and tokens in Crystal (header, subject/process incl. `_ex` and
  64-bit, path, attribute, argument, return with BSM→local `Errno`, text,
  exec args/env, IP addresses and ports, sockets, sequence, exit, groups,
  IPC, rights, privilege, zonename → `Record#jail`, opaque/data, trailer)
  with praudit-style `to_s` / `to_line`; `Trail.each_record` / `records` /
  `parse` / `files` / `current`, `Trail::Reader` for any IO (with
  auditd's file tokens) and `Trail::Filter` (events, classes, auid, euid,
  ruid, pid, jail, success, time range). `Audit::Pipe` reads auditpipe(4)
  with local preselection (`classes:`, `non_attributable:`,
  `preselect_auid`), queue limits, flush and stats, fiber-friendly.
  `Audit.event_info`, `event_classes`, `class_mask` and `class_names` read
  audit_event(5) and audit_class(5).

## [15.1.33] - 2026-12-14

### Added

- `FreeBSD::MAC` (`require "freebsd/mac"`) for MAC framework policies:
  `MAC::BSDExtended` — mac_bsdextended / ugidfw(8) rules through
  libugidfw: `Rule.parse` / `#to_s` in ugidfw syntax, a `Rule.build` DSL
  (`subject uid:/gid:/jail:`, `object uid:/gid:/filesys:/suid:/sgid:/
  uid_of_subject:/gid_of_subject:/type:`, `negate:`, `not:`, `mode`),
  typed readers, and the kernel list (`rules`, `rule?`, `add`, `set`,
  `delete`, `clear`, `count`, `slots`, `enabled?`, `first_match`,
  `logging`); `MAC::PortACL` — mac_portacl rules (`build` DSL with user
  and group names, `parse` / `format`, `rules=`, `add`, `delete`) and its
  sysctls; `MAC::Do` — mac_do rules for mdo(1) with a full parser of the
  15.1 grammar (`from>to`, target flags, `*` / `.`), a `build` DSL and
  `rules=`; `MAC.loaded?` / `MAC.load` for the policy modules.
- Jail specs: `mac_do "uid=1001>uid=0"` (`mac.do.rules`, validated) and
  `mac_do :inherit` / `:disable`.
- `FreeBSD::MAC` reads and writes its sysctls through `FreeBSD::Sysctl`,
  so writes are checked against the OID's kind and range first.

## [15.1.32] - 2026-12-14

### Added

- `FreeBSD::Devd`: devd(8) events from its client socket
  (`/var/run/devd.seqpacket.pipe`, or the `/var/run/devd.pipe` stream).
  `Devd.open` / `Devd.listen` / `Devd.running?`; `Connection#receive`
  (with timeout), `#wait_for`, `#each` (filtered by system / subsystem /
  type, strings or regexes) and `#channel` for fibers. `Devd::Event.parse`
  reads notifications (`!system=… subsystem=… type=…` with quoted data)
  and device attach / detach / nomatch lines (`+`, `-`, `?`, with device,
  parent, location and pnpinfo). `Devd::RctlEvent` decodes rctl's
  `devctl` action (rule, pid, ruid, jail) via `Event#rctl`,
  `Connection#each_rctl` and `#receive_rctl`.

## [15.1.31] - 2026-12-14

### Added

- `FreeBSD::Sysctl` (sysctl(3), like sysctl(8)): `get` / `get?` decode by
  the OID's kind (`Int64`, `UInt64`, integer arrays, strings, opaque
  `Bytes`), typed `get_i64` / `get_u64` / `get_string` / `get_bytes`;
  `set` checks kind, range, read-only and boot-time tunables before
  writing (`true`/`false` as 1/0); `oid` metadata (kind, format, flags,
  description, label, MIB) from the kernel's `{0,x}` nodes; `each` /
  `list` / `children` walk subtrees with sysctl(8)'s `CTLFLAG_SKIP`
  rules; `time` (struct timeval), `clockinfo`, `loadavg`.

### Changed

- `net` (`Net.fibs`), `cpuset` (`Cpuset.domain_count`), `rctl` (settings,
  `kern.hz`), `bhyve` (`Bhyve.available?`) and `zfs` (ioctl version check)
  use `FreeBSD::Sysctl` instead of their own `sysctlbyname` calls.

## [15.1.30] - 2026-12-13

### Added

- WireGuard in `FreeBSD::Net` (wg(4) over the `SIOCSWG` / `SIOCGWG`
  nvlist ioctls): `WireGuard::Key` (`generate`, `generate_preshared`,
  `public_key` via libcrypto's X25519, base64 `parse` / `to_s`, secret
  keys hidden from `inspect`); `Interface#wireguard` reads the
  configuration and peer state (`WireGuard::Config`, `WireGuard::Peer`
  with endpoint, allowed IPs, keepalive, last handshake, rx/tx bytes) and
  `Config#to_conf` writes it as `wg showconf`; `Interface#configure_wireguard`
  and the `private_key` / `listen_port` / `fwmark` / `peer` /
  `remove_peer` / `replace_peers` / `wireguard_config` directives in
  `Net.create(:wg)`, `Interface#update` and jail `vnet_interface` blocks;
  wg(8) / wg-quick(8) configuration files with `WireGuard::Settings.parse`
  / `.load` and `Interface#load_wireguard_config` (`wg setconf` /
  `addconf`; `Address` and `MTU` applied).
- `NVList::Builder#nvlist_array` for arrays of nested nvlists.

### Fixed

- `Net::Interface#up` / `#down` (and `up` in specs) use `SIOCSIFFLAGS`
  like ifconfig(8) instead of rtnetlink, which only set `IFF_UP` without
  calling the driver: wg(4) never opened its sockets and other drivers
  skipped their init.

## [15.1.29] - 2026-12-13

### Added

- `FreeBSD::Net` routes over rtnetlink: `Net.routes(fib:, family:)`
  (also `fib: :all`), `Net.route_to` (longest match), `Net.route?`,
  `Net.default_route`, `Net.add_route` (gateway, `interface:`,
  link-local `"fe80::1%if"`, `kind: :blackhole / :reject`, `mtu:`,
  `weight:`, `replace:`, `append:`), `Net.delete_route`,
  `Net.set_default_route`, `Net.fibs`, and the all-or-nothing
  `Net.add_routes { default …; route …; blackhole … }` DSL. `Route`
  reports flags, protocol, MTU, weight, expiry and multipath next hops.
- `FreeBSD::Net.in_vnet(jail) { … }` / `Net::Vnet`: run any `Net` call in
  a vnet jail's network stack, with sockets opened inside the jail and
  passed back over `SCM_RIGHTS`.
- `FreeBSD::Jail`: `vnet_interface iface { address …; up }`, `loopback`,
  `default_route`, `route` and `routes { … }` in jail specs (they imply
  `vnet`; applied right after creation, the jail removed on failure), and
  `Handle#in_vnet`.
- `FreeBSD::Netlink.using(protocol, fd) { … }` to send requests through an
  already open socket.

## [15.1.28] - 2026-12-13

### Added

- `FreeBSD::Cpuset`: cpuset(2) CPU affinity and NUMA domain policy.
  Targets (`Cpuset.process`, `.thread`, `.jail`, `.set`, `.irq`, `.domain`)
  with `#cpus` / `#cpus=`, `#available`, `#cpuset_id`, `#assign`,
  `#domains` / `#set_domains`; `Cpuset.cpus`, `.create`, `.domain_count`;
  cpuset(1) CPU lists (`"0-3,6"`) via `Cpuset.list` / `.format`.
- `FreeBSD::Jail`: `cpus "0-3", domains:, policy:` in jail specs (applied
  right after creation, the jail removed if refused), `Handle#cpuset`.
- `FreeBSD::Bhyve`: `pin vcpu, cpus` (`vcpu.N.cpuset`, bhyve `-p`) and
  `host_cpus` in VM specs, `Guest#cpuset`.

## [15.1.27] - 2026-12-13

### Added

- `FreeBSD::Devfs`: devfs(8) rulesets through the `DEVFSIO_*` ioctls.
  `Devfs.define { … }` (a `Rules` DSL: `hide`, `unhide`, `rule` with user,
  group, mode and device type, `include_ruleset`), `Devfs.rulesets`,
  `Ruleset#rules` / `#add` / `#delete` / `#clear` / `#replace` (all or
  nothing) / `#apply(to:)` / `#use(on:)`, `Devfs.apply(rule, to:)`; `Rule`
  parses and prints devfs(8) syntax; devfs.rules(5) via `Devfs.parse_conf`
  / `.read_conf` / `.load_conf` with `$name` references.
- `FreeBSD::Jail`: `devfs_rules { … }` in jail specs defines the jail's
  ruleset before it is created (given or first free number), sets
  `devfs_ruleset` and is used by `mount_devfs`; `Jail.with` deletes it.
  `Spec#teardown` undoes mounts, devfs rules and rctl limits of a
  persistent jail. `mount_devfs` without a ruleset now follows the jail's
  rules or `devfs_ruleset` parameter (default still 4); `ruleset: 0`
  mounts unfiltered.

## [15.1.26] - 2026-12-13

### Added

- `FreeBSD::Mount`: nmount(2) / unmount(2) / getfsstat(2). Constructors for
  nullfs, tmpfs (size, mode, uid, gid, inodes), devfs (ruleset), procfs and
  fdescfs, any other filesystem by name; block directives for the mount
  flags, `nocover`, `emptydir` and filesystem options. Kernel error
  messages (`errmsg`) in the exceptions. `Mount.all` / `.find` / `.of`
  return `MountPoint`s with flags and usage; `#unmount(force:)`,
  `#remount(read_only:)`; `Mount.with` for temporary mounts.
- `FreeBSD::Jail`: `mount` (nullfs), `mount_tmpfs`, `mount_devfs`,
  `mount_procfs`, `mount_fdescfs` and `mount spec` in jail specs: mounted
  below the jail path before it is created, unmounted when creation fails
  and by `Jail.with`; `Spec#unmount` for persistent jails.

## [15.1.25] - 2026-12-13

### Added

- `FreeBSD::Rctl`: rctl.conf(5) like rc.d/rctl: `Rctl.parse_conf`,
  `.read_conf`, `.load_conf` (all or nothing; `replace: true` for exactly
  the file's rules, restoring the old ones on failure), `.to_conf` and
  `.clear`. `Rule.parse` and `Rctl.add(String)` take rctl(8) syntax with
  user names.
- `FreeBSD::Rctl`: the `kern.racct.*` sysctls as `Rctl.settings` (throttle
  durations also as `Time::Span`) and `Rctl.configure { … }` to change them,
  set back when one is refused. Large rule lists grow the buffer up to
  `kern.racct.rctl.maxbufsize` instead of a fixed 16 MiB.

## [15.1.24] - 2026-12-13

### Added

- `FreeBSD::Rctl`: rctl(8) resource limits and RACCT usage through the
  rctl(2) syscalls. Subjects (`Rctl.process`, `.user`, `.loginclass`,
  `.jail`) with `#usage`, `#rules`, `#limits`, `#unlimit` and a limit DSL
  (one directive per resource, amounts with units or `Time::Span`, actions
  as symbols or signals, `per:`); `Rule` parsing and formatting; adding
  several rules is all or nothing. Errors say when `kern.racct.enable` is
  off.
- `FreeBSD::Jail`: `limit` / `limits` in jail specs (added before the jail
  is created, removed again by `Jail.with`), `Jail.update(name) { limit … }`,
  `Handle#rctl`.
- `FreeBSD::Bhyve`: `limit` / `limits` in VM specs for the bhyve process,
  `Guest#rctl` for what a guest costs the host.
- CI: the FreeBSD VM boots with `kern.racct.enable=1` (prepare, then reboot
  via `cache-after-prepare`, which also caches the prepared image).

### Fixed

- CI: the bhyve guest specs are pending (with a warning) instead of failing
  on runners that expose no hardware virtualization to the FreeBSD VM; the
  CI log says which kind of runner it got. On Intel runners (nested
  VT-x), where bhyve guests froze the whole CI VM, only the specs that run
  guest code are pending; the VM object specs still run.

## [15.1.23] - 2026-12-13

### Fixed

- `FreeBSD::Bhyve`: guests started without `input:` used to get `/dev/null`
  as stdin, which bhyve's stdio console polls at full CPU (it is always
  readable). The default is now a pipe kept open by the `Guest`
  (`Guest#console_input`). This also made the UEFI guest specs flaky on
  the CI runner.

- API docs publishing (GitHub Pages): `FreeBSD::ZFS::Dataset` and `Pool`
  did not type-check on non-FreeBSD platforms (their `name` ivar was only
  initialized inside a FreeBSD-only branch), which broke `crystal docs` on
  the Linux runner since 15.1.16. CI now builds the docs on Linux for every
  pull request.
- `FreeBSD::Capsicum` sandboxed SQLite: the VFS `unlink` override now
  passes `AT_RESOLVE_BENEATH` like the other routed calls, so a symlinked
  directory below a registered base cannot lead a delete outside it before
  `cap_enter`.

## [15.1.22] - 2026-12-13

### Added

- `FreeBSD::Netgraph` (`require "freebsd/netgraph"`): netgraph(4) on
  libnetgraph. `Netgraph.nodes` / `.node`, `Node#hooks`, `#mkpeer`,
  `#connect`, `#rmhook`, `#name=`, `#shutdown` and `#msg` (node messages in
  ngctl's text form). `Netgraph::Bridge.create(name) { uplink …; eiface … }`
  builds a persistent ng_bridge with eifaces and NIC uplinks (ng_ether);
  `#add_eiface`, `#attach` / `#detach`, `#free_link`, `#stats`, `#destroy`.
  `Netgraph.eiface_pair` connects two eifaces back to back (netgraph's
  epair), with `eiface_peer` and `destroy_eiface_pair`.
- `FreeBSD::Bhyve` specs: `network :netgraph, path:, peerhook:` (also
  `socket:` and `hook:`) attaches a guest NIC to a netgraph node.

## [15.1.21] - 2026-12-13

### Added

- `FreeBSD::Net` bridges: spanning tree and member settings.
  `Interface#bridge_status` (protocol, priority, timers, bridge and root
  ids, root port and cost, address cache), `#configure_bridge`,
  `#bridge_members` / `#bridge_member` (flags, port, priority, path cost,
  STP state and role, address limits) and `#configure_member`. The DSL
  gains `member … stp:, edge:, priority:, …`, `configure_member`, `stp` and
  `cache`. Values are checked against bridgestp(4)'s limits.

## [15.1.20] - 2026-12-13

### Fixed

- `FreeBSD::PF` netlink errors: FreeBSD reports a positive errno in netlink
  acknowledgements (Linux a negative one); errors from pf's netlink calls
  now carry the right errno and the kernel's message.

### Added

- `FreeBSD::Net` (`require "freebsd/net"`): network interfaces over
  rtnetlink and a few ioctls. `Net.create(kind) { … }` creates bridges,
  taps, vlans, loopbacks and other cloned interfaces, `Net.epair` epairs,
  with an ifconfig-like DSL (name, mtu, mac, description, addresses, bridge
  members, up/down); `Net.interfaces` / `.interface` / `.addresses` read
  them; `Interface` changes state, MTU, MAC, description and addresses,
  renames, destroys, manages bridge members, and moves to a vnet jail
  (`#move_to`, `Net.reclaim`). A vlan's tag and parent are read with
  `SIOCGETVLAN`, because the FreeBSD 15.1 netlink dump drops them.
- `FreeBSD::Netlink` (`require "freebsd/netlink"`): the netlink(4) client
  behind `freebsd/net` and `freebsd/pf` (dumps, acknowledgements with the
  kernel's error text, generic netlink families).

## [15.1.19] - 2026-12-13

### Added

- `FreeBSD::Bhyve` (`require "freebsd/bhyve"`): virtual machines. A DSL
  (`Bhyve.create` / `.spec`) declares cpus, topology, memory, UEFI firmware
  or bhyveload(8), disks (virtio-blk, nvme, ahci), CD-ROMs, networks (tap,
  slirp with host forwards, e1000), serial consoles, a VNC framebuffer, 9p
  shares and pass-through as bhyve_config(5) variables, and runs bhyve(8);
  `Bhyve::Guest` waits with the exit reason, shuts down, powers off,
  resets, kills and destroys; `Bhyve.with` runs ephemeral VMs.
  `Bhyve::VM` (libvmmapi): list, create, destroy, topology, memory, active
  vCPUs, statistics, the guest clock, reset and power off.

## [15.1.18] - 2026-12-13

### Added

- `FreeBSD::PF.rules` reads back the targets of `route-to`, `reply-to` and
  `dup-to` rules (through pf's netlink family, which can select the route
  pool; all pool addresses are now read that way). A routing rule without
  an address family takes its target's, as pfctl does, and takes one
  target (the ioctl interface cannot set route pool options).

## [15.1.17] - 2026-12-13

### Added

- `FreeBSD::PF` (`require "freebsd/pf"`): pf control through the `/dev/pf`
  ioctls and the "pfctl" netlink family (FreeBSD installs no pf library).
  A pf.conf-like DSL (`pass`, `block`, `match`, `nat`, `rdr`, `binat`,
  `no_*`, `anchor` with inline anchors, `nat_anchor` / `rdr_anchor` /
  `binat_anchor`, `table`) with pfctl's defaults, list expansion and checks,
  loaded atomically into an anchor (`PF.load`, `PF.ruleset`, `PF.flush`).
  `PF.rules` reads rules back with counters, `Rule#to_s` prints them like
  `pfctl -sr`, `PF.anchors` / `.anchor_paths`. `PF::Table`: create, add,
  delete, replace, test, clear, flags, statistics. `PF.states`,
  `.kill_states`, `.clear_states`. `PF.status`, `.enable` / `.disable`,
  timeouts, limits, interfaces and `skip`, debug level.
- `FreeBSD::NVList`: `Builder#number_array` / `#string_array`,
  `PullParser#read_number_array` / `#read_string_array` /
  `#read_nvlist_array` (and `?` forms), `#each_key`, `#keys` and `#to_h`.

## [15.1.16] - 2026-12-13

### Added

- `FreeBSD::ZFS` (`require "freebsd/zfs"`): ZFS management on libzfs.
  `ZFS.open` / `.list` / `.roots` / `.create` / `.create_volume` /
  `.snapshot` / `.receive`; `Filesystem`, `Volume` and `Snapshot` with
  property access (`#[]`, `#property` with source, `#properties`, user
  properties), `#update` / `#inherit`, `#rename`, `#destroy` (recursive,
  deferred), `#mount` / `#unmount`, `#rollback`, `#clone`, `#promote`, holds,
  `Snapshot#send` and `Filesystem#jail`. A property DSL (`Properties`) for
  create/update/clone. `ZFS::Pool` for status, properties, the vdev tree and
  scrubs, and `Pool.create` (layout DSL `PoolSpec`) / `#export` /
  `Pool.import` / `#destroy`. The property catalogue (`ZFS.describe`,
  `ZFS.catalogue`), `ZFS.valid_name?`, `ZFS.parse_size` / `.format_size`.
  Raises instead of letting libzfs_core terminate the process when the zfs
  module is not visible (e.g. inside a jail).

## [15.1.15] - 2026-12-13

### Added

- `FreeBSD::Privsep` (#8): privilege-separated process graphs with typed RPC,
  declared with `process` / `serves` / `talks_to` in `FreeBSD::Sandbox.define`.
- `FreeBSD::Jail` (`require "freebsd/jail"`): jail management on libjail(3).
  `Jail.create` / `.find` / `.all` / `.set`, `Jail::Handle` (`#get`, `#[]`,
  `#to_h`, `#update`, `#remove` and typed helpers), and the kernel parameter
  catalogue (`Jail.params`, `Jail.describe`). Unknown names and bad values
  are rejected before any syscall. Kernel errors carry the kernel's message.
- `Jail::Handle#spawn` / `#run` / `#fork` / `#attach!` (and `Jail.attach!`): run
  commands or Crystal blocks inside a jail via `Capsicum.pdfork`, with
  `Process.run`-style args, env, chdir and stdio redirection. Failures while
  entering the jail or executing the command are raised in the parent
  (`ExecError`, `NotFoundError`, …).
- DSL for declaring jails (`Jail.create "name" do … end`, `Jail.spec`,
  `Jail.update`, `Handle#update { … }`) with typed directives (`path`,
  `hostname`, `ip4`, `allow`, `deny`, `children max:`, …) and a `param`
  escape hatch.
- Jail descriptors (FreeBSD 15): `Jail.open`, `Jail.create(..., descriptor: true
  / owning: true)`, `Jail::Descriptor`. Handles with a descriptor route every
  operation through it. `Jail.with` scopes an ephemeral jail to a block via an
  owning descriptor.
- `jail` directive for `FreeBSD::Sandbox.define` (main and privsep `process`
  blocks): a process enters its own ephemeral jail (or joins an existing one)
  after its resources are open and before hardening, privilege drop and
  `cap_enter`. Backed by `Jail.enter`.

## [15.1.12] - 2026-10-11

### Changed

- Bumped the `ameba` dev dependency from `~> 1.6.0` to `~> 1.7.0`.

### Fixed

- Resolved new `ameba` 1.7.0 lint findings: added spacing around macro
  expressions (`Lint/WhitespaceAroundMacroExpression`) across the `casper`
  bindings, removed redundant `nil` returns in `Capsicum::Directory`
  (`Style/RedundantNilInControlExpression`), switched a multi-line curly
  block to `do`/`end` in a spec (`Style/MultilineCurlyBlock`), dropped an
  unused `rescue` variable in a sandbox spec fixture
  (`Lint/UnusedRescueVariable`), and removed a now-unneeded
  `ameba:disable Metrics/CyclomaticComplexity` directive
  (`Lint/UnneededDisableDirective`).
