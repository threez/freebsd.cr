# Ideas

FreeBSD subsystems this shard does not cover yet, roughly in the order they
would pay off. Already covered: Capsicum, casper, privsep, privdrop,
sandbox, nvlist, jail, ZFS, pkg, pf, bhyve, net, netlink,
netgraph, rctl, mount, devfs, cpuset, routes, WireGuard, sysctl, kld, devd
events, libprocstat, MAC policies (bsdextended, portacl, do) and audit
(writer, trail and auditpipe reader).

## Completing jails and VMs

1. ~~**mount / nmount(2)**~~ — done: `FreeBSD::Mount` (nullfs, tmpfs,
   devfs, procfs, fdescfs, any filesystem by name) and `mount` directives
   in jail specs. Still open: fstab(5) parsing.
2. ~~**devfs rulesets**~~ — done: `FreeBSD::Devfs` (rulesets, rules DSL,
   devfs.rules loading) and `devfs_rules` in jail specs.
3. ~~**cpuset(2)**~~ — done: `FreeBSD::Cpuset`, `cpus` in jail specs,
   `pin` / `host_cpus` in bhyve specs.
4. ~~**Routes**~~ — done: routes in `FreeBSD::Net` (per FIB, multipath,
   blackhole/reject), `Net.in_vnet` for a vnet jail's stack, and
   `vnet_interface` / `loopback` / `default_route` / `route` in jail
   specs; nexthop objects, ARP/NDP and route change events followed.

## Networking

5. ~~**WireGuard (if_wg)**~~ — done: `Net::WireGuard` keys, interface
   and peer configuration over the nvlist ioctls, wg(8) / wg-quick(8)
   config files, and wg directives in `Net.create` and jail
   `vnet_interface` blocks.
6. **lagg and carp** — link aggregation and redundant addresses, also in
   the net README's not-covered list.
7. **ipfw** and ~~**dummynet**~~ — dummynet done: `FreeBSD::Dummynet`
   configures pipes, queues and schedulers (bandwidth, delay, loss,
   masks, RED, CoDel/PIE, FQ-CoDel/FQ-PIE) and reads them back with their
   flows; pf rules use them with `dnpipe` / `dnqueue`. Still open: ipfw
   itself (rules, tables, NAT), the other firewall.
14. ~~**VXLAN and interface groups**~~ — done. — overlay networks between hosts for
    jails and VMs (vxlan(4), `VXLAN_CMD_*` in net/if_vxlan.h), and
    interface groups for group-based pf rules (`SIOCAIFGROUP`,
    `SIOCGIFGMEMB`); both on the net README's not-covered list.
15. ~~**pfsync**~~ — done. — state synchronisation for a redundant firewall pair,
    together with carp (6); pfsync(4), net/if_pfsync.h.
16. ~~**if_ovpn**~~ — done. — the kernel OpenVPN data channel (ovpn(4), nvlist
    ioctls in net/if_ovpn.h), next to WireGuard.

## Storage

8. **GEOM** — libgeom for disks and providers, gpart partitions, md(4)
   memory disks and GELI encryption.
17. ~~**Boot environments**~~ — done. — create, activate, mount and destroy ZFS boot
    environments like bectl(8), the safety net for host upgrades
    (libbe(3), be.h; /lib/libbe.so.1 is in base).
18. ~~**ACLs, extended attributes and file flags**~~ — done. — NFSv4 ACLs on ZFS
    datasets, metadata in extattrs, immutable (`schg`) base templates for
    thin jails; acl(3), extattr(2), chflags(2) / lchflags(2).
19. ~~**fstab**~~ — done. — getfsent(3) parsing, still open from mount (1).

## Events and introspection

9. ~~**devd / devctl events**~~ — done: `FreeBSD::Devd` reads devd's
   socket into typed events (notifications, attach/detach/nomatch) with
   filters and a fiber channel, and decodes rctl's `devctl` action
   (`RctlEvent`).
10. ~~**libprocstat**~~ — done: `FreeBSD::Procstat` (processes, threads,
    open files with sockets and rights, memory maps, argv/env, limits),
    `Jail::Handle#processes` and `Process#rctl`. Still open: kernel
    stacks, advisory locks, kqueue contents.
11. ~~**Reading audit trails**~~ — done: `Audit::Trail` (BSM record and
    token parser, trail files, filters) and `Audit::Pipe` (auditpipe(4)
    with preselection).
12. ~~**Generic sysctl**~~ — done: `FreeBSD::Sysctl` (typed get/set,
    OID metadata, subtree walking, common structs); rctl, bhyve, ZFS,
    net and cpuset use it.
20. ~~**kqueue event source**~~ — done. — one event loop for a supervisor:
    `EVFILT_PROC` (exit, fork, track), `EVFILT_SIGNAL`, `EVFILT_VNODE`,
    `EVFILT_TIMER`, and 15's `EVFILT_JAIL` / `EVFILT_JAILDESC` (jail
    set, attach, remove, child). Today only `EVFILT_PROCDESC` is used, in
    capsicum's process descriptors. See https://reviews.freebsd.org/D51940.
21. ~~**inotify**~~ — done. — new in 15: watch files and directories without
    polling, relative to a directory fd so it also works in capability
    mode (inotify(2), `inotify_init1`, `inotify_add_watch_at`).
22. ~~**procctl supervision**~~ — done. — the reaper (`PROC_REAP_ACQUIRE`, `GETPIDS`,
    `KILL`) for init-style cleanup in jails, `PROC_PDEATHSIG_CTL`,
    `PROC_NO_NEW_PRIVS_CTL`, `PROC_ASLR_CTL`; procctl(2). Only
    `PROC_TRACE_CTL` is used today.
23. ~~**Host metrics**~~ — done. — per-disk I/O (libdevstat(3)), kernel memory zones
    (libmemstat(3)) and swap (kvm_getswapinfo(3)) for dashboards.

## Security

13. ~~**MAC framework**~~ — done: `FreeBSD::MAC` with mac_bsdextended
    (ugidfw rules via libugidfw), mac_portacl and mac_do rules, and
    `mac_do` in jail specs.
24. ~~**Users, groups and login classes**~~ — done. — provisioning without `pw`:
    libutil `pw_*` / `gr_*`, getpwent(3), login_cap(3),
    setusercontext(3), setloginclass(2).

## Configuration and containers

25. ~~**rc.conf and kenv**~~ — done (rc.conf: see 27; kenv: `FreeBSD::Kenv`) — read and write rc.conf files (host and jail)
    with sysrc(8) semantics, and loader tunables with kenv(2).
26. ~~**OCI runtime spec**~~ — done. — turn an OCI `config.json` into a `Jail::Spec`
    with mounts, devfs rules and rctl limits, to work with podman on
    FreeBSD (sysutils/ocijail, Handbook "Containers" chapter).

## Host and guest provisioning

Provisioning hosts and VMs still means shelling out to sysrc, service,
fetch, xz, makefs, pkg and local-unbound-control. Each item lists what
that looks like today and the least this shard has to offer for it to go
away, roughly in the order they pay off.

27. ~~**rc.conf (finishes 25)**~~ — done. `sysrc` today: set a value only if it
    differs (`sysrc -n` first), in /etc/rc.conf and in rc.conf.d files
    (also inside a guest's seed). Minimum: `RC::Conf.get(name, file:)`,
    `set` (returns whether it changed, keeps mode, atomic rename),
    `delete`, `enabled?(service)`, a root prefix for jails or a mounted
    disk, sysrc's quoting. Parse only `NAME="value"` lines and comments,
    never evaluate sh. Share the "write a file only if its content
    changed, return true if it did" helper with 28 and 32; it is the most
    reused few lines in provisioning code (unbound and dnsmasq config, rc
    scripts, rc.conf).
28. ~~**rc services**~~ — done. `service X status|start|stop|restart|onestart`:
    status polled every few seconds for a handful of services, restart
    with an `onestart` fallback when the service is not enabled. Minimum:
    `RC::Service.new(name)` with `exists?`, `enabled?`, `running?`,
    `start/stop/restart/reload` and the `one*` forms, typed errors (exit
    status and output), optional jail or chroot. Running the rc script is
    enough; no native pid logic needed. Pairs with 20/22 later.
29. ~~**Release images (download, verify, unpack)**~~ — done. today: `fetch -s` for
    the size, `fetch -o` with a fiber polling the file size for progress,
    SHA-256 from CHECKSUM.SHA256, then `xz -dc | dd of=/dev/zvol/...`.
    Minimum: `Release::Image(version, arch, flavor, fs, format)` builds the
    URL and file name (`FreeBSD-15.2-RELEASE-amd64-BASIC-CLOUDINIT-ufs.raw.xz`,
    also snapshots and STABLE), an HTTP download with redirects, resume,
    progress callback and timeout, BSD-style checksum parsing and streamed
    verification, and an xz-decoding reader so the image goes straight into
    a device or file with no `xz` and `dd`. Note: the VM-IMAGES checksum
    file is not signed, so TLS is the only authenticity check; say so in
    the docs. Later: base.txz and kernel sets, `freebsd-update`.
30. ~~**libarchive**~~ — done. one binding gives both xz/txz/zstd reading (29, pkg
    and base sets) and ISO 9660 writing (31) from the libarchive in base.
    Minimum: read an archive from an IO (entries, streaming data), write
    iso9660 with Rock Ridge and a volume id from in-memory entries.
31. ~~**ISO 9660 and nuageinit input**~~ — done. today: write meta-data and
    user-data to a temp dir, `makefs -t cd9660 -o rockridge,label=cidata`,
    `openssl passwd -6` for the root password hash, and user-data built by
    string interpolation. Move: (a) a seed builder over 30 (no makefs, no
    temp dir; Rock Ridge matters because nuageinit reads lower-case
    `meta-data`/`user-data`); (b) `Crypt.sha512(password, salt)` over
    libcrypt, because nuageinit stores a plaintext `chpasswd` password
    verbatim, so it can never match; (c) typed `CloudInit::UserData`,
    `MetaData` and `NetworkConfig` (v1/v2), serialised with std YAML, whose
    keys are taken from /usr/libexec/nuageinit (it handles fqdn, hostname,
    timezone, groups, users, ssh_authorized_keys, ssh_keys, ssh_pwauth,
    chpasswd, write_files, runcmd, bootcmd, packages, package_update,
    package_upgrade, network; the Lua file is the reference) and that
    warns on keys it ignores; (d) a `CloudInit.rearm` helper for cloned
    disks: nuageinit only runs when /firstboot exists, so a clone needs
    `touch /firstboot`, new ssh host keys and no old authorized_keys,
    either over ssh or on a mounted root. Gotchas to document: bootcmd
    runs after rc.conf was read, so changes belong in rc.conf.d; a new
    `instance-id` alone does not start a second first boot.
32. ~~**unbound**~~ — done. local-unbound gets a conf.d file (interfaces,
    access-control, a static zone with SOA/NS/A, a PTR zone) and, per
    host, A and PTR records through `local-unbound-control
    local_data[_remove]`, plus a second file with all records, because
    unbound forgets live `local_data` when it restarts. Minimum:
    `Unbound::Config` (server clause, local-zone types, records
    A/AAAA/PTR/CNAME/TXT/SOA rendered to text, forward and stub zones),
    `Unbound::Control` over the control socket (`local_data`,
    `local_data_remove`, `local_zone`, `reload`, `status`,
    `list_local_data`) with typed errors, and `reverse_name(ip)` /
    `ptr_zone(cidr)`. `Zone#persist` writes the same records to the
    conf.d file so the live and durable copies cannot drift. dnsmasq (DHCP
    reservations) stays out: third-party, and 27's file helper covers it.
33. ~~**Host and process stats**~~ — done. today: seven sysctls for memory (page
    size, free + inactive, wired, physmem), `kern.cp_time` decoded by hand
    and sampled as a delta, `Sysctl.loadavg`, `hw.ncpu`; per-process CPU %
    and RSS by running `ps`. Minimum: `Host.memory` (total, free, active,
    inactive, wired, swap), `Host.cpu` with a sampler object that returns
    percent since its previous call (also per CPU from `kern.cp_times`),
    `Host.load`, `uptime`, `ncpu`; `Procstat` or `kern.proc.pid` for a
    process's %cpu and RSS instead of `ps`.
34. ~~**ZFS templates, clones and snapshot lifecycle**~~ — done. the patterns behind
    a golden image and per-machine snapshots: create a sparse volume with
    `volmode=dev`, write an image into it, snapshot `@golden`, clone per
    machine, grow the clone (never shrink), snapshot / list with used and
    referenced, roll back (`destroy_newer`), clone a machine from another
    one's snapshot. Clones pin their origin, which needs: `defer_destroy`
    awareness (a deleted-but-pinned snapshot is only hidden), listing all
    clones of a volume, promoting dependants before destroying a volume
    (loop until none are left, with a name-clash check first), and finding
    which snapshots a rollback would destroy that clones depend on.
    Minimum: `Snapshot#pending_delete?`, `Snapshot#destroy(defer:)`
    (exists), `Volume#dependents` (snapshot name to clone path),
    `Volume#release_dependents` (returns the snapshots that moved),
    `Volume#rollback_blockers(snap)`, `Volume#grow_to(size)` that refuses
    to shrink, `ZFS.parse_size` / `format_size` ("20G", "1.5T"), and
    `Volume#wait_device(timeout)`, because /dev/zvol nodes appear
    asynchronously and callers poll `File.exists?` for them. A
    `ZFS::Template` (create, fill from a block or IO, snapshot, clone
    with optional size, remove half-made volumes on failure) packages the
    image flow.
35. ~~**pkg: the one thing missing**~~ — done. installing a few packages today is
    `pkg info -e` / `pkg install -y`; the jobs API already has `add`, so
    the only extra is `Pkg.ensure(names)` (install what is missing, update
    the catalog first, bootstrap pkg if only the base stub exists) with
    the event callback for progress.

Smaller things worth a line each: a command runner with typed errors,
timeout, stdin, an output cap and cancellation; an nmdm(4) console helper
(open the pair, keep a ring buffer, type input, detect a `login:` prompt
before sending a password); and `pf.conf` anchor management (check or add
the `nat-anchor` / `rdr-anchor` / `anchor` lines, then `pfctl -f`).

## Services for hosting jails

A jail-hosting daemon that runs unprivileged needs root helpers it can
ask for typed operations, in the style of the existing `services/`
(API, handler, policy, `THREAT.md` entry, policy specs that run anywhere,
live specs on FreeBSD). Rendering stays out of the root helpers:
templates are rendered in an unprivileged process and only the bytes
cross into `Files`. Nothing here executes commands in a jail.

New services, roughly smallest first:

| Service | What it does | Policy |
| --- | --- | --- |
| ~~Mount~~ (done: `Services::Mount`) | Nullfs shares into a jail's `shares/` directory, plus the linuxulator mounts | source and target prefixes, allowed filesystem types and options |
| ~~Switch, extended with epair~~ (done) | An epair per jail owner: MAC, MTU taken from the bridge, a-side on the bridge, b-side handed to the jail. Ownership is the interface description, as for taps | owner and interface-name patterns, limit |
| ~~Files~~ (done: `Services::Files`) | Installs rendered bytes (nginx, PF, sshd, resolv.conf) at allow-listed paths in a jail | path patterns, size and mode, no symlinks |
| ~~Users~~ (done: `Services::Accounts`) | Accounts, groups and `authorized_keys` below a jail root | name, group, uid and home patterns, SafeFS beneath the jail root |
| ZfsFilesystem | Filesystems, not volumes: clone from a template snapshot, snapshot, set quota, rename into trash, defer-destroy, promote, list, usage | prefix, ownership marker, settable properties (quota and a deleted-at marker only), rename only into the trash prefix |
| Jail (the large one) | Creates and removes jails from a typed record and supervises them with adopt-on-restart, like Bhyve. Runs start and stop, applies cpuset and rctl rules, reports usage and rctl events (for OOM restarts) | name pattern, path below a dataset prefix, allow-list of `jail.conf` parameters, bounded limits, an `eb_` interface the service owns |

Notes:

- A jail's own `rc.conf` is already covered by the RcConf service.
- The jail daemon's control parts (a proxy config check, pkg bootstrap)
  need either an allow-list of typed commands or a replacement by Pkg,
  RcService and a config-check rpc.
- Open decision: whether the Jail service replaces `/etc/jail.conf` and
  `service jail`, or the daemon keeps generating `jail.conf` for boot.
  Replacing it is cleaner for policy but changes boot ordering and
  rollback. Keep `jail.conf` generation for the first stages and decide
  before cutover.

Extensions to existing services:

- **PF** only does typed port forwards. Full NAT and ingress rule files
  need more typed rule kinds or per-jail anchors; first look at what the
  daemon's current renderer emits (the part with the most uncertainty).
- **Pkg** needs the list of non-automatic packages and removal, a policy
  for a pkgbase repository (the script uses `signature_type: none`), and
  one for `pkg_files` URLs, which today is an arbitrary URL install.
- A binding and policy for the site's own jail-limits kernel module
  (`hw.ncpu` and `hw.physmem` inside a jail) belongs in the Jail
  helper's policy, not in the generic bindings.

Rough effort: Mount, epair and Files are small; Users, ZfsFilesystem and
the Pkg additions medium; PF and especially Jail large.

## Less central

- DTrace (libdtrace: large, no stable API)
- Wireless (net80211, wlan interfaces)
- CAM / SMART disk health
- iSCSI targets (ctld) and NFS exports
- libucl configuration (no header in base), libxo output, ktrace(2),
  hwpmc (libpmc), labeled MAC policies (mac(3))

## Gaps in covered areas

~~Done~~ (15.1.38): jail watches (`EVFILT_JAILDESC`, `EVFILT_JAIL`; owning
descriptors were already there), ZFS bookmarks, channel programs and pool
events, bridge VLAN filtering, ARP/NDP, nexthop objects and route
monitoring, pf `nat-to` / `rdr-to` / `af-to` (over pf's netlink rule
interface), source nodes and Ethernet rules, netgraph data hooks and
typed ng_vlan, ng_nat and ng_ksocket nodes.

Still open there: pf Ethernet anchors, `binat-to` on filter rules and
ALTQ; ng_ksocket `accept` and socket options; watching interface and
address changes.

## Suggested order

The jail DSL is self-contained, and events (devd, audit), process
introspection and MAC policies are covered. What is left is mostly
networking and storage: **lagg and carp** (6) to round off networking,
**ipfw** (7; dummynet is done), then **GEOM** (8) for disks,
memory disks and GELI.

After those, for host and jail management: **boot environments** (17)
before upgrades, a **kqueue event source** (20) with **procctl**
supervision (22) for running services and jails, **users and groups**
(24) and **rc.conf** (25) for provisioning, then **VXLAN** (14) and
**pfsync** (15) for multi-host setups.
