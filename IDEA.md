# Ideas

FreeBSD subsystems this shard does not cover yet, roughly in the order they
would pay off. Already covered: Capsicum, casper, privsep, privdrop,
sandbox, nvlist, jail, ZFS, pkg (read-only), pf, bhyve, net, netlink,
netgraph, rctl, mount and the audit event writer.

## Completing jails and VMs

1. ~~**mount / nmount(2)**~~ — done: `FreeBSD::Mount` (nullfs, tmpfs,
   devfs, procfs, fdescfs, any filesystem by name) and `mount` directives
   in jail specs. Still open: fstab(5) parsing.
2. **devfs rulesets** — build the ruleset a jail's `devfs_ruleset`
   refers to (devfs(8) `rule` ioctls) instead of only naming an existing
   number.
3. **cpuset(2)** — CPU and NUMA domain pinning for processes, jails and
   bhyve vCPUs; the counterpart of rctl's `pcpu` limit.
4. **Routes** — rtnetlink `RTM_NEWROUTE` / `RTM_DELROUTE` / dumps on top
   of `FreeBSD::Netlink`, including per-FIB and per-vnet tables, so vnet
   jails and VM bridges get default routes without route(8). Listed as
   not covered in the net README.

## Networking

5. **WireGuard (if_wg)** — keys, peers, allowed IPs and endpoints. if_wg
   is configured with nvlist ioctls (`SIOCSWG` / `SIOCGWG`), which the
   nvlist binding already handles.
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
10. **libprocstat** — per-process open files, memory maps, threads and
    resource usage (what procstat(1) shows); pairs with rctl usage.
11. **Reading audit trails** — auditpipe(4) and BSM record parsing; only
    the writer exists today.
12. **Generic sysctl** — typed read, write and tree walking, replacing the
    one-off `sysctlbyname` calls in rctl, bhyve and ZFS.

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

Next: **devfs rulesets** (2): with mounts done, they make the jail
DSL self-contained, with its own filesystem and device rules and no
shelling out. **Routes** (4) is the cheapest next step because the
rtnetlink code already exists. **devd events** (9) gives rctl's `devctl`
action somewhere to go.
