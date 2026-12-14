# Ideas

FreeBSD subsystems this shard does not cover yet, roughly in the order they
would pay off. Already covered: Capsicum, casper, privsep, privdrop,
sandbox, nvlist, jail, ZFS, pkg (read-only), pf, bhyve, net, netlink,
netgraph, rctl, mount, devfs, cpuset, routes, WireGuard and the audit
event writer.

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

9. **devd / devctl events** — a reader for `/var/run/devd.seqpacket.pipe`
   (device attach/detach, link state, ZFS events). It would also deliver
   rctl's `devctl` action, which can be configured today but not received.
10. ~~**libprocstat**~~ — done: `FreeBSD::Procstat` (processes, threads,
    open files with sockets and rights, memory maps, argv/env, limits),
    `Jail::Handle#processes` and `Process#rctl`. Still open: kernel
    stacks, advisory locks, kqueue contents.
11. **Reading audit trails** — auditpipe(4) and BSM record parsing; only
    the writer exists today.
12. ~~**Generic sysctl**~~ — done: `FreeBSD::Sysctl` (typed get/set,
    OID metadata, subtree walking, common structs); rctl, bhyve, ZFS,
    net and cpuset use it.

## Security

13. **MAC framework** — mac_bsdextended (ugidfw rules), mac_portacl and
    mac_do policies alongside Capsicum and jails.

## Less central

- DTrace (libdtrace: large, no stable API)
- pkg write operations (install, upgrade, remove)
- Wireless (net80211, wlan interfaces)
- CAM / SMART disk health
- iSCSI targets (ctld) and NFS exports

## Suggested order

With mounts, devfs rulesets, cpusets, vnet routing and WireGuard done,
the jail DSL is self-contained. Next: **devd events** (9), which also
gives rctl's `devctl` action somewhere to go, or **lagg and carp** (6) to
round off networking.
