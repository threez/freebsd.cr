# freebsd

Crystal bindings for FreeBSD system libraries — opt-in by sub-library.

Each sub-library is a separate require. `require "freebsd"` alone pulls in
nothing but the `FreeBSD::VERSION` constant — no C libraries are linked until
you explicitly require the sub-library you need:

```crystal
require "freebsd/pkg"       # libpkg — package management
require "freebsd/capsicum"  # Capsicum — capability mode sandboxing
require "freebsd/casper"    # libcasper — privilege-separated services
require "freebsd/sandbox"   # Sandbox.define — one-shot sandboxed process declaration
require "freebsd/privsep"   # privilege-separated process graphs with typed RPC
require "freebsd/nvlist"    # libnv — named-value lists
require "freebsd/privdrop"  # setuid/setgid/chroot helpers
require "freebsd/jail"      # libjail — create, inspect and remove jails
require "freebsd/zfs"       # libzfs — datasets, snapshots, send/receive and pools
require "freebsd/pf"        # pf — firewall rules, tables and states
require "freebsd/dummynet"  # dummynet(4) — traffic shaping: pipes, queues, schedulers
require "freebsd/bhyve/all" # libvmmapi + bhyve(8) — virtual machines
require "freebsd/net"       # rtnetlink — interfaces, bridges, epairs, vlans, routes, WireGuard
require "freebsd/netlink"   # netlink(4) client used by net and pf
require "freebsd/netgraph/all" # libnetgraph — netgraph nodes, ng_bridge, eifaces
require "freebsd/rctl"      # rctl(2) — resource limits and usage (RACCT)
require "freebsd/mount"     # nmount(2) — nullfs, tmpfs, devfs mounts; mount listing
require "freebsd/devfs"     # devfs(8) rulesets — which devices a devfs mount shows
require "freebsd/cpuset"    # cpuset(2) — CPU affinity and NUMA policy
require "freebsd/sysctl"    # sysctl(3) — typed kernel state and tunables
require "freebsd/kld"       # kld(4) — kernel modules, like kldstat/kldload/kldunload
require "freebsd/devd"      # devd(8) events — device, interface, ZFS and rctl notifications
require "freebsd/mac"       # MAC policies — ugidfw rules, portacl, mac_do
require "freebsd/procstat"  # libprocstat — processes, open files, memory maps
require "freebsd/audit"     # libbsm — BSM audit event writer and trail/auditpipe reader
require "freebsd/rc"        # rc.conf (sysrc) and rc services (service)
require "freebsd/host"      # memory, CPU, load and per-process stats
require "freebsd/unbound"   # local-unbound config and control socket
require "freebsd/archive"   # libarchive — tar/cpio/zip/ISO 9660, xz/zstd/gzip
require "freebsd/release"   # download, verify and unpack release VM images
require "freebsd/cloud_init" # nuageinit seed ISO, user-data, Crypt.sha512, rearm
require "freebsd/be"        # libbe — ZFS boot environments, like bectl
require "freebsd/fstab"     # fstab parsing, editing and atomic writing
require "freebsd/acl"       # NFSv4 and POSIX.1e ACLs
require "freebsd/ext_attr"  # extattr(2) extended attributes
require "freebsd/file_flags" # chflags(2) file flags
require "freebsd/kqueue"    # kqueue event source: processes, signals, files, timers, jails
require "freebsd/inotify"   # inotify(2) file and directory watches (FreeBSD 15)
require "freebsd/procctl"   # procctl(2) controls and the reaper
require "freebsd/kenv"      # kenv(2) kernel environment, loader.conf editing
require "freebsd/users"     # users, groups and login classes without pw(8)
require "freebsd/oci"       # OCI runtime-spec bundles as jails
require "freebsd/services"  # service processes with an nvlist-only API (archive, zfs, pkg, sqlite, ...)
```

Mix and match only what your application needs.

---

- **`freebsd/pkg`** — [libpkg] package management. Query installed packages,
  search repository catalogs, install/remove/upgrade packages via the jobs API,
  manage annotations and locks, register event callbacks for progress reporting.
  `Pkg.ensure(names)` installs what is missing (catalog update first, pkg
  bootstrapped from the base stub if needed) with an event block for progress.

- **`freebsd/capsicum`** — [Capsicum] kernel capability mode (`cap_enter`,
  fd rights, `pdfork` process descriptors). Use this alone when you only need
  sandboxing without the libcasper service framework.

- **`freebsd/casper`** — [libcasper] services built on top of
  `freebsd/capsicum`: DNS, file, net, syslog, pwd/grp/sysctl, and a
  pure-Crystal audit helper for capsicum-safe BSM writes. Lets a sandboxed
  process delegate privileged work to a trusted helper. Includes transparent
  integrations for Crystal's stdlib (`Socket::Addrinfo`, `File`, `Log`).

- **`freebsd/sandbox`** — `Sandbox.define`, a declarative one-block front door
  for sandboxing a whole process: privilege drop, Casper resources, bound
  ports, and pre-opened files/directories, run in the one mandatory order.
  Also covers pre-sandbox priming (`tz_data`, `tls_context`) for stdlib/OpenSSL
  state that must be loaded from disk before `cap_enter`.

- **`freebsd/privsep`** — OpenBSD-style privilege separation (think `imsg`, on
  `nvlist`). Declare APIs with `Privsep.service` (typed rpcs, events, errors,
  fd passing) and a graph of sandboxed processes inside `Sandbox.define`
  (`process` / `serves` / `talks_to`). Secrets such as a KMS key live in their
  own hardened process; the wire is guarded (protocol violations, rate limits,
  error budgets) and fails closed.

- **`freebsd/nvlist`** — [libnv] encoder/decoder. Named-value lists used
  internally by libcasper and the FreeBSD kernel for structured data exchange.

- **`freebsd/privdrop`** — [setuid]/setgid/`setgroups`/`initgroups`/chroot
  privilege-drop helpers with correct-ordering documentation and environment
  scrubbing. Use before entering capability mode to relinquish root cleanly.

- **`freebsd/jail`** — [libjail] jail management. Create, look up, inspect,
  update and remove jails using jail(8) parameter names, with kernel type
  checking of every parameter and the kernel's own error messages; jail
  descriptors and kqueue watches for changes, attaches and removal;
  `throttle` limits a jail's bandwidth (dummynet and pf), CPU and disk I/O
  (rctl).

- **`freebsd/zfs`** — [libzfs] ZFS management. Create, inspect, update and
  destroy filesystems, volumes and snapshots with a property DSL; rollback,
  clone, promote, holds, bookmarks, send/receive and jail delegation; Lua
  channel programs; pool status, vdev tree, scrub, the pool event log, and
  pool create / export / import / destroy with a layout DSL.
  Golden-image templates: `ZFS::Template` creates a sparse `volmode=dev` volume,
  fills it, snapshots `@golden` and clones it per machine; `Volume#dependents`,
  `#release_dependents` and `#rollback_blockers` handle clones that pin
  snapshots, `#grow_to` and `#wait_device` cover resizing and `/dev/zvol` readiness.

- **`freebsd/pf`** — [pf] packet filter control without a C library (there
  is none): a pf.conf-like rule DSL loaded atomically into anchors with
  pfctl's defaults (including `nat-to`, `rdr-to`, `af-to` and Ethernet
  rules), rules read back with counters and printed like `pfctl -sr`,
  tables, the state table and source nodes (list and kill), status,
  timeouts, limits and interfaces; `dnpipe` / `dnqueue` send traffic to
  dummynet.

- **`freebsd/dummynet`** — [dummynet] traffic shaping and network
  emulation like dnctl(8): pipes (bandwidth, delay, loss), queues with
  weights and masks, schedulers (WF2Q+, QFQ, RR, PRIO, FQ-CoDel, FQ-PIE),
  RED and CoDel/PIE, read back with per-flow counters.

- **`freebsd/bhyve`** — [bhyve] virtual machines: declare a VM with a DSL
  (cpus, NUMA, memory, UEFI or bhyveload, disks, network, consoles,
  framebuffer, TPM, SMBIOS, fw_cfg, 9p shares, pass-through) and run it
  with bhyve(8), restarting on reboot; inspect vCPU registers, guest
  memory and capabilities, power off, reset and destroy the kernel's VMs
  through libvmmapi.

- **`freebsd/net`** — network interfaces without a C library (libifconfig
  is not installed): create and destroy bridges, taps, epairs, vlans and
  other cloned interfaces with an ifconfig-like DSL; up/down, MTU, MAC,
  description, IPv4/IPv6 addresses, bridge members and VLAN filtering,
  renames, routes (per FIB, multipath, blackhole/reject, nexthop objects),
  ARP/NDP tables, a monitor for route and neighbor changes, WireGuard
  tunnels (keys, peers, wg(8) config files), moving interfaces into vnet
  jails and configuring a vnet jail's interfaces and routes from the host.
  Uses rtnetlink plus a few ioctls.
  Also VXLAN overlays (vxlan(4)), interface groups for pf rules, pfsync(4) and
  the in-kernel OpenVPN data channel (ovpn(4)).

- **`freebsd/netgraph`** — [libnetgraph] netgraph(4): nodes, hooks and
  control messages (node-specific ones in ngctl's text form), data hooks
  to send and receive packets, VLAN, NAT and kernel socket nodes, and
  Ethernet bridges with virtual interfaces and NIC uplinks, the netgraph
  alternative to if_bridge + tap/epair; works with vnet jails, pf and
  bhyve's netgraph network backend.

- **`freebsd/rctl`** — [rctl] resource limits on RACCT accounting, through
  the rctl(2) syscalls: usage and limits for processes, users, login
  classes and jails with a limit DSL (`memoryuse "512m"`, `pcpu 50`,
  `readbps "10m", action: :throttle`); jail and bhyve specs take limits too.

- **`freebsd/mount`** — [nmount] mounting and unmounting (nullfs, tmpfs,
  devfs with rulesets, procfs, fdescfs, or any filesystem by name with its
  options) and listing mounts with usage; jail specs mount below the jail
  root before it is created and unmount with ephemeral jails.

- **`freebsd/devfs`** — [devfs] rulesets: define them with a DSL (hide,
  unhide, owner, group, mode, include), apply them to devfs mounts, load
  devfs.rules(5); jail specs define their own ruleset with `devfs_rules`.

- **`freebsd/cpuset`** — [cpuset] CPU affinity and NUMA domain policy for
  processes, threads, jails, sets and IRQs; jail specs take `cpus`, bhyve
  specs pin vCPUs (`pin`) and the bhyve process (`host_cpus`).

- **`freebsd/sysctl`** — [sysctl] typed reads and writes (values decoded by
  the OID's kind, writes checked against it), OID metadata and
  descriptions, walking subtrees like sysctl(8), and common structs
  (boot time, load average, clock rates).

- **`freebsd/kld`** — [kld] kernel modules: the loaded files and the
  modules in them (also those built into the kernel), loading and
  unloading, and kernel symbol lookup; net, netgraph, MAC and bhyve load
  their modules through it.

- **`freebsd/devd`** — [devd] events: read devd's client socket and get
  typed events (devices attaching and detaching, interface link changes,
  ZFS events, …) with filters, a fiber channel, and rctl's `devctl`
  action decoded into the matched rule, process and jail.

- **`freebsd/mac`** — [MAC] policies next to Capsicum and jails:
  mac_bsdextended file system rules (ugidfw, via libugidfw, with a DSL),
  mac_portacl low-port rules and mac_do credential rules for mdo(1);
  loading the modules; jail specs take `mac_do` rules.

- **`freebsd/procstat`** — [libprocstat] process inspection like ps(1) and
  procstat(1): processes and threads, open files with socket addresses and
  Capsicum rights, memory maps, command lines, environments, resource limits
  and usage; `Jail::Handle#processes` and rctl subjects per process.

- **`freebsd/rc`** — rc.conf and rc services without `sysrc` or `service`:
  `RC::Conf` get/set/delete/`enabled?` on /etc/rc.conf and rc.conf.d files
  (change detection, atomic write, mode kept, `root:` prefix for jails and
  mounted disks, sysrc quoting; the file is parsed, never evaluated) and
  `RC::Service` (`running?`, `start`/`stop`/`restart`/`reload` and the `one*`
  forms, optionally in a jail or chroot, typed errors with exit status and
  output).

- **`freebsd/host`** — host and process statistics without top, vmstat,
  uptime or ps: memory and swap, a CPU sampler (percent since its previous
  call, total and per CPU), load, uptime, and per-process %cpu and RSS.
  Works unprivileged, also in jails.
  Also per-disk I/O rates (libdevstat), kernel UMA memory zones (libmemstat)
  and swap devices.

- **`freebsd/unbound`** — local-unbound: render unbound.conf (server clause,
  local zones with A/AAAA/PTR/CNAME/TXT/SOA records, forward and stub zones),
  drive a running daemon over its control socket like local-unbound-control,
  `reverse_name` / `ptr_zone`, and `Zone#persist` so live and durable records
  cannot drift.

- **`freebsd/archive`**, **`freebsd/release`**, **`freebsd/cloud_init`** —
  libarchive from the base system (streaming readers for tar, cpio, zip,
  ISO 9660 and xz/zstd/gzip; writers including ISO 9660 with Rock Ridge);
  VM image download, checksum verification and xz extraction straight into
  a file or device; and the nuageinit NoCloud seed ISO from typed user-data,
  meta-data and network config, `Crypt.sha512`, and `CloudInit.rearm` for
  cloned disks.

- **`freebsd/be`** — [libbe] ZFS boot environments like bectl(8): list, create
  (from the running BE, another BE or a snapshot), snapshot, activate (also
  temporary), mount and `with_mounted` (patch a BE or use it as a jail root),
  rename, destroy, export and import, with typed errors.

- **`freebsd/fstab`**, **`freebsd/acl`**, **`freebsd/ext_attr`**,
  **`freebsd/file_flags`** — file system metadata: fstab(5) parsing and an
  atomic round-trip writer; NFSv4 and POSIX.1e ACLs (acl(3)); extended
  attributes (extattr(2)); and file flags (chflags(2), with securelevel-aware
  errors).

- **`freebsd/kqueue`**, **`freebsd/inotify`**, **`freebsd/procctl`**,
  **`freebsd/kenv`** — process and system events and control: a kqueue event
  source for supervisors (process exit/fork/exec/track, signals, vnodes,
  timers, jails, user wakeups) that waits without blocking other fibers;
  inotify(2) on FreeBSD 15, also relative to a directory descriptor in
  capability mode; procctl(2) controls and `Reaper.supervise` for init-style
  cleanup of descendants; and kenv(2) with loader.conf editing.

- **`freebsd/users`** — users, groups and login classes without pw(8):
  libutil-locked edits of master.passwd and group on the host or under a root
  prefix, SHA-512 password hashes, and typed login.conf(5) lookups with
  setloginclass(2) and setusercontext(3).

- **`freebsd/oci`** — OCI runtime-spec bundles as jails, the way ocijail does
  for podman: `config.json` parsed into typed structs, converted to a
  `Jail::Spec` (mounts, devfs rules, rctl limits, jail parameters, vnet) with
  typed warnings for what cannot be applied, and `create`/`start`/`kill`/
  `delete`/`state` with the state kept in JSON files.

- **`freebsd/services`** — the risky parts of the library as separate processes with an nvlist-only API,
  like libcasper's `system.*` services: archive parsing and decompression (sandboxed, no privileges),
  release downloads, cloud-init seeds and `rearm`, rc.conf editing, rc services, host statistics,
  local-unbound control, ZFS templates and clones, package installation and a SQLite database (WAL mode,
  sandboxed). Every service denies everything until its handler is given allow-lists, speaks libnv
  messages that any C client can use, and runs either from `Sandbox.define` or as a daemon on a Unix
  socket. See the [services index](src/freebsd/services/README.md).

- **`freebsd/audit`** — [libbsm] / [OpenBSM] audit event writer. Lets Crystal
  applications emit structured BSM audit records to FreeBSD's audit subsystem.
  Event types are mapped directly from [OCSF] class UIDs (`bsm = ocsf_uid + 40000`),
  with per-class activity enums and a `write_activity` API that resolves the
  event class automatically from the activity value. Reads audit trails and
  live auditpipe(4) records into typed BSM records with filters (event,
  class, user, jail, outcome, time).

[libpkg]: https://man.freebsd.org/cgi/man.cgi?query=pkg
[Capsicum]: https://www.cl.cam.ac.uk/research/security/capsicum/
[libcasper]: https://man.freebsd.org/cgi/man.cgi?query=libcasper
[libnv]: https://man.freebsd.org/cgi/man.cgi?query=libnv
[setuid]: https://man.freebsd.org/cgi/man.cgi?query=setuid
[libbsm]: https://man.freebsd.org/cgi/man.cgi?query=libbsm
[OpenBSM]: https://github.com/openbsm/openbsm
[OCSF]: https://schema.ocsf.io
[libjail]: https://man.freebsd.org/cgi/man.cgi?query=jail&sektion=3
[libzfs]: https://openzfs.github.io/openzfs-docs/man/master/8/zfs.8.html
[pf]: https://man.freebsd.org/cgi/man.cgi?query=pf&sektion=4
[dummynet]: https://man.freebsd.org/cgi/man.cgi?query=dummynet&sektion=4
[bhyve]: https://man.freebsd.org/cgi/man.cgi?query=bhyve&sektion=8
[libnetgraph]: https://man.freebsd.org/cgi/man.cgi?query=netgraph&sektion=3
[rctl]: https://man.freebsd.org/cgi/man.cgi?query=rctl&sektion=8
[nmount]: https://man.freebsd.org/cgi/man.cgi?query=nmount&sektion=2
[devfs]: https://man.freebsd.org/cgi/man.cgi?query=devfs&sektion=8
[cpuset]: https://man.freebsd.org/cgi/man.cgi?query=cpuset&sektion=1
[sysctl]: https://man.freebsd.org/cgi/man.cgi?query=sysctl&sektion=3
[kld]: https://man.freebsd.org/cgi/man.cgi?query=kld&sektion=4
[libbe]: https://man.freebsd.org/cgi/man.cgi?query=libbe&sektion=3
[devd]: https://man.freebsd.org/cgi/man.cgi?query=devd&sektion=8
[MAC]: https://man.freebsd.org/cgi/man.cgi?query=mac&sektion=4
[libprocstat]: https://man.freebsd.org/cgi/man.cgi?query=libprocstat

> **Platform:** FreeBSD primary, DragonFlyBSD best-effort. On other platforms
> the shard compiles cleanly but any call raises `UnsupportedPlatformError`.

## Versioning

Versions follow `<freebsd_major>.<minor>.<update>` — the first number tracks
the FreeBSD major release the bindings target (e.g. `15.x.x` for FreeBSD 15),
the second is a feature increment, and the third is this shard's own update
counter (bug fixes, lint/tooling changes, etc.), not a FreeBSD point-release
number. The initial release for a given FreeBSD major version starts at
`<major>.0.0` (e.g. `15.0.0` = first release targeting FreeBSD 15.0-RELEASE).

## Installation

Add to `shard.yml`:

```yaml
dependencies:
  freebsd:
    github: threez/freebsd.cr
```

then `shards install`.

## Module layering

Requiring a module does not load heavier modules it merely integrates with.
Lower layers never require higher ones; a feature spanning two modules lives
in a bridge file of the higher one (`freebsd/jail/kqueue` adds `Kqueue#watch_jail`,
`freebsd/jail/rc` makes jail handles an `RC::Target`, `freebsd/procstat/rctl` adds `Process#rctl`).
`freebsd/jail` is the core only; `freebsd/jail/{mount,devfs,cpuset,net,rctl,mac,procstat,throttle}`
add the spec/handle features and `freebsd/jail/all` loads everything. Optional pieces are
separate requires (`freebsd/host/process`, `freebsd/devd/rctl`,
`freebsd/sandbox/tls`, `freebsd/procstat/rctl`). `spec/require_policy_spec.cr`
enforces this, so a program that does not use jails does not compile jail.

## Sub-libraries

See each sub-library's README for full API documentation and examples:

- [`freebsd/pkg`](src/freebsd/pkg.cr)
- [`freebsd/capsicum`](src/freebsd/capsicum/README.md)
- [`freebsd/casper`](src/freebsd/casper/README.md)
- [`freebsd/sandbox`](src/freebsd/sandbox/README.md)
- [`freebsd/privsep`](src/freebsd/privsep/README.md)
- [`freebsd/nvlist`](src/freebsd/nvlist/README.md)
- [`freebsd/privdrop`](src/freebsd/privdrop/README.md)
- [`freebsd/jail`](src/freebsd/jail/README.md)
- [`freebsd/zfs`](src/freebsd/zfs/README.md)
- [`freebsd/pf`](src/freebsd/pf/README.md)
- [`freebsd/dummynet`](src/freebsd/dummynet/README.md)
- [`freebsd/bhyve`](src/freebsd/bhyve/README.md)
- [`freebsd/net`](src/freebsd/net/README.md)
- [`freebsd/netgraph`](src/freebsd/netgraph/README.md)
- [`freebsd/rctl`](src/freebsd/rctl/README.md)
- [`freebsd/mount`](src/freebsd/mount/README.md)
- [`freebsd/devfs`](src/freebsd/devfs/README.md)
- [`freebsd/cpuset`](src/freebsd/cpuset/README.md)
- [`freebsd/sysctl`](src/freebsd/sysctl/README.md)
- [`freebsd/kld`](src/freebsd/kld/README.md)
- [`freebsd/devd`](src/freebsd/devd/README.md)
- [`freebsd/mac`](src/freebsd/mac/README.md)
- [`freebsd/procstat`](src/freebsd/procstat/README.md)
- [`freebsd/audit`](src/freebsd/audit/README.md)
- [`freebsd/rc`](src/freebsd/rc/README.md)
- [`freebsd/host`](src/freebsd/host/README.md)
- [`freebsd/unbound`](src/freebsd/unbound/README.md)
- [`freebsd/archive`](src/freebsd/archive/README.md)
- [`freebsd/release`](src/freebsd/release/README.md)
- [`freebsd/cloud_init`](src/freebsd/cloud_init/README.md)
- [`freebsd/be`](src/freebsd/be/README.md)
- [`freebsd/fstab`](src/freebsd/fstab/README.md)
- [`freebsd/acl`](src/freebsd/acl/README.md)
- [`freebsd/ext_attr`](src/freebsd/ext_attr/README.md)
- [`freebsd/file_flags`](src/freebsd/file_flags/README.md)
- [`freebsd/kqueue`](src/freebsd/kqueue/README.md)
- [`freebsd/inotify`](src/freebsd/inotify/README.md)
- [`freebsd/procctl`](src/freebsd/procctl/README.md)
- [`freebsd/kenv`](src/freebsd/kenv/README.md)
- [`freebsd/users`](src/freebsd/users/README.md)
- [`freebsd/oci`](src/freebsd/oci/README.md)
- [`freebsd/services`](src/freebsd/services/README.md) (index of the service processes, with a README per service)

## Security

The library runs as root against files and data that other parties influence (guest disks, OCI
bundles, release images, send streams). [`THREAT.md`](THREAT.md) is the threat model, the rules
every module follows, the index of all review findings and the issues that span modules. Each
module has its own `THREAT.md` next to its README (for example
[`src/freebsd/oci/THREAT.md`](src/freebsd/oci/THREAT.md)) with its findings, the controls in place
and what remains. Read the "Controls" section of the root file before passing untrusted paths,
roots or bundles to the library, and the changelog for the secure defaults that have an opt-out.

## Development

```sh
shards install
crystal spec
```

On non-FreeBSD hosts most specs are marked `pending`. To exercise the real
bindings, run the suite on a FreeBSD 15.2 host or VM (CI runs on 15.2; the
version number of the shard tracks the FreeBSD release).

### Make tasks

The `Makefile` wraps the common workflows:

| Task             | What it does                                                        |
| ---------------- | ------------------------------------------------------------------- |
| `make all`       | `clean fmt lint docs spec` — the full local check.                  |
| `make fmt`       | Format the code (`crystal tool format`).                            |
| `make fmtcheck`  | Verify formatting without writing (`crystal tool format --check`).  |
| `make lint`      | Run ameba (builds it via `shards install` if needed).               |
| `make fix`       | Run ameba with `--fix` to auto-correct findings.                    |
| `make spec`      | Run the spec suite (`crystal spec -v`).                             |
| `make coverage`  | Branch coverage of `services` and `privsep` (see below).            |
| `make docs`      | Build the API docs into `docs/`.                                    |
| `make version`   | Sync the `VERSION` constant in `src/` to `shard.yml`'s version.     |
| `make tag`       | Create the annotated git tag `vX.Y.Z` from `shard.yml`'s version.   |

**Branch coverage.** The services run as root and parse input from untrusted
clients, so their specs aim at every branch (the method SQLite's test suite is
built on), not just every line. Crystal has no coverage mode, and the services
run in forked, sandboxed, re-executed children, so `tools/branch_cov.cr` rewrites
a copy of the tree: every method entry, `if`/`unless` arm (also the implicit
`else`), `case` arm, loop and block body, `rescue`, and the right side of `&&`/`||`
records a hit in a shared, file-backed byte map that every process (before or
after `cap_enter`) writes. `make coverage` runs the specs on that copy and lists
the branches no spec reached; run it as root (see the test VM in `CLAUDE.md`) to
include the root-only paths.

**Fuzzing.** `spec/fuzz_support.cr` is a small seeded fuzzer for the service
interfaces, in two layers, both in the normal spec run (a few seconds):

- `spec/services/fuzz_spec.cr` calls `dispatch(op, payload, fds)` of every
  service handler with generated, mutated and hostile payloads. It reads the
  rpcs and their parameter types from each API's `API_SIGNATURE`, so a new rpc is
  fuzzed without touching the spec. The contract it checks: an `Outcome` or a
  `ProtocolError`, never another exception, never a hang, no descriptor left open.
- `spec/privsep/fuzz_wire_spec.cr` feeds `Wire#receive` damaged, truncated and
  over-announced messages with real descriptors attached.

A failure prints the seed. `FUZZ_SEED=7 FUZZ_ITERATIONS=20000 crystal spec -D
without_mt spec/services/fuzz_spec.cr` is the long soak; `FUZZ_TRACE=1` prints each
payload before it is dispatched, so the last line names the case that killed the
process. The services that act on pf, interfaces and rc scripts are fuzzed as root
only with `FUZZ_ROOT=1`, in a disposable VM. `spec/fuzz_support_spec.cr` checks that
the fuzzer finds what it should.

**Releasing:** bump the `version:` field in `shard.yml` first, then run
`make version` so the `VERSION` constant in `src/freebsd.cr` stays in sync —
they must match. Commit both together (`bump version to X.Y.Z`), and optionally
`make tag` to tag the release.

## Contributing

1. Fork it (<https://github.com/threez/freebsd.cr/fork>)
2. Create your feature branch (`git checkout -b my-new-feature`)
3. Commit your changes (`git commit -am 'Add some feature'`)
4. Push to the branch (`git push origin my-new-feature`)
5. Open a Pull Request

## Contributors

- [Vincent Landgraf](https://github.com/threez) — creator and maintainer
