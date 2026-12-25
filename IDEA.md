# Ideas

FreeBSD subsystems this shard does not cover yet, roughly in the order they
would pay off. Everything implemented is documented in `README.md` and
`CHANGELOG.md`; this file lists only what is open.

## Networking

6. **lagg and carp** — link aggregation and redundant addresses, also in
   the net README's not-covered list.
7. **ipfw** — rules, tables and NAT, the other firewall (dummynet is done).

## Storage

8. **GEOM** — libgeom for disks and providers, gpart partitions, md(4)
   memory disks and GELI encryption.

## Introspection

- libprocstat: kernel stacks, advisory locks, kqueue contents.

Smaller things worth a line each: a command runner with typed errors,
timeout, stdin, an output cap and cancellation; and an nmdm(4) console helper
(open the pair, keep a ring buffer, type input, detect a `login:` prompt
before sending a password).

## Services for hosting jails

A jail-hosting daemon that runs unprivileged needs root helpers it can
ask for typed operations, in the style of the existing `services/`
(API, handler, policy, `THREAT.md` entry, policy specs that run anywhere,
live specs on FreeBSD). Rendering stays out of the root helpers:
templates are rendered in an unprivileged process and only the bytes
cross into `Files`. Nothing here executes a command the client chose in a jail.

All the services planned for this exist (Mount, Switch with epair, Files,
Accounts, Jail, ZfsFilesystem, and the Pkg and PF extensions; see
`src/freebsd/services/README.md`). Open:

- The jail daemon's control parts (a proxy config check, pkg bootstrap)
  need either an allow-list of typed commands or a replacement by Pkg,
  RcService and a config-check rpc.
- Open decision: whether the Jail service replaces `/etc/jail.conf` and
  `service jail`, or the daemon keeps generating `jail.conf` for boot.
  Replacing it is cleaner for policy but changes boot ordering and
  rollback. Keep `jail.conf` generation for the first stages and decide
  before cutover.

## Less central

- DTrace (libdtrace: large, no stable API)
- Wireless (net80211, wlan interfaces)
- CAM / SMART disk health
- iSCSI targets (ctld) and NFS exports
- libxo output, ktrace(2), hwpmc (libpmc), labeled MAC policies (mac(3))

## Still open in covered areas

pf's ALTQ (not in the GENERIC kernel, so it needs a custom kernel to test;
dummynet covers shaping); ng_ksocket `accept` and socket options; watching interface and address changes.

## Suggested order

Networking and storage: **lagg and carp** (6), **ipfw** (7), then **GEOM**
(8) for disks, memory disks and GELI. For jail hosting only the two
points above are left.
