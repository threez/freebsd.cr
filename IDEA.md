# Ideas

FreeBSD subsystems this shard does not cover yet, roughly in the order they
would pay off. Already covered: Capsicum, casper, privsep, privdrop,
sandbox, nvlist, jail, ZFS, pkg (read-only), pf, bhyve, net, netlink,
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
14. **VXLAN and interface groups** — overlay networks between hosts for
    jails and VMs (vxlan(4), `VXLAN_CMD_*` in net/if_vxlan.h), and
    interface groups for group-based pf rules (`SIOCAIFGROUP`,
    `SIOCGIFGMEMB`); both on the net README's not-covered list.
15. **pfsync** — state synchronisation for a redundant firewall pair,
    together with carp (6); pfsync(4), net/if_pfsync.h.
16. **if_ovpn** — the kernel OpenVPN data channel (ovpn(4), nvlist
    ioctls in net/if_ovpn.h), next to WireGuard.

## Storage

8. **GEOM** — libgeom for disks and providers, gpart partitions, md(4)
   memory disks and GELI encryption.
17. **Boot environments** — create, activate, mount and destroy ZFS boot
    environments like bectl(8), the safety net for host upgrades
    (libbe(3), be.h; /lib/libbe.so.1 is in base).
18. **ACLs, extended attributes and file flags** — NFSv4 ACLs on ZFS
    datasets, metadata in extattrs, immutable (`schg`) base templates for
    thin jails; acl(3), extattr(2), chflags(2) / lchflags(2).
19. **fstab** — getfsent(3) parsing, still open from mount (1).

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
20. **kqueue event source** — one event loop for a supervisor:
    `EVFILT_PROC` (exit, fork, track), `EVFILT_SIGNAL`, `EVFILT_VNODE`,
    `EVFILT_TIMER`, and 15's `EVFILT_JAIL` / `EVFILT_JAILDESC` (jail
    set, attach, remove, child). Today only `EVFILT_PROCDESC` is used, in
    capsicum's process descriptors. See https://reviews.freebsd.org/D51940.
21. **inotify** — new in 15: watch files and directories without
    polling, relative to a directory fd so it also works in capability
    mode (inotify(2), `inotify_init1`, `inotify_add_watch_at`).
22. **procctl supervision** — the reaper (`PROC_REAP_ACQUIRE`, `GETPIDS`,
    `KILL`) for init-style cleanup in jails, `PROC_PDEATHSIG_CTL`,
    `PROC_NO_NEW_PRIVS_CTL`, `PROC_ASLR_CTL`; procctl(2). Only
    `PROC_TRACE_CTL` is used today.
23. **Host metrics** — per-disk I/O (libdevstat(3)), kernel memory zones
    (libmemstat(3)) and swap (kvm_getswapinfo(3)) for dashboards.

## Security

13. ~~**MAC framework**~~ — done: `FreeBSD::MAC` with mac_bsdextended
    (ugidfw rules via libugidfw), mac_portacl and mac_do rules, and
    `mac_do` in jail specs.
24. **Users, groups and login classes** — provisioning without `pw`:
    libutil `pw_*` / `gr_*`, getpwent(3), login_cap(3),
    setusercontext(3), setloginclass(2).

## Configuration and containers

25. **rc.conf and kenv** — read and write rc.conf files (host and jail)
    with sysrc(8) semantics, and loader tunables with kenv(2).
26. **OCI runtime spec** — turn an OCI `config.json` into a `Jail::Spec`
    with mounts, devfs rules and rctl limits, to work with podman on
    FreeBSD (sysutils/ocijail, Handbook "Containers" chapter).

## Less central

- DTrace (libdtrace: large, no stable API)
- pkg write operations (install, upgrade, remove)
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
