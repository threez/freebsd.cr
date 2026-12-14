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
   specs. Still open: nexthop objects, ARP/NDP, route change events.

## Networking

5. ~~**WireGuard (if_wg)**~~ — done: `Net::WireGuard` keys, interface
   and peer configuration over the nvlist ioctls, wg(8) / wg-quick(8)
   config files, and wg directives in `Net.create` and jail
   `vnet_interface` blocks.
6. **lagg and carp** — link aggregation and redundant addresses, also in
   the net README's not-covered list.
7. **ipfw and dummynet** — the other firewall, and the usual tool for
   bandwidth shaping and latency simulation (pipes, queues).

## Storage

8. **GEOM** — libgeom for disks and providers, gpart partitions, md(4)
   memory disks and GELI encryption.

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

## Security

13. ~~**MAC framework**~~ — done: `FreeBSD::MAC` with mac_bsdextended
    (ugidfw rules via libugidfw), mac_portacl and mac_do rules, and
    `mac_do` in jail specs.

## Less central

- DTrace (libdtrace: large, no stable API)
- pkg write operations (install, upgrade, remove)
- Wireless (net80211, wlan interfaces)
- CAM / SMART disk health
- iSCSI targets (ctld) and NFS exports

## Suggested order

The jail DSL is self-contained, and events (devd, audit), process
introspection and MAC policies are covered. What is left is mostly
networking and storage: **lagg and carp** (6) to round off networking,
**ipfw and dummynet** (7) for shaping, then **GEOM** (8) for disks,
memory disks and GELI.
