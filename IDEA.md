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
| ZfsFilesystem | Filesystems, not volumes: clone from a template snapshot, snapshot, set quota, rename into trash, defer-destroy, promote, list, usage | prefix, ownership marker, settable properties (quota and a deleted-at marker only), rename only into the trash prefix |
| Jail (the large one) | Creates and removes jails from a typed record and supervises them with adopt-on-restart, like Bhyve. Runs start and stop, applies cpuset and rctl rules, reports usage and rctl events (for OOM restarts) | name pattern, path below a dataset prefix, allow-list of `jail.conf` parameters, bounded limits, an `eb_` interface the service owns |

Done so far: Mount, Switch with epair, Files and Accounts (see
`src/freebsd/services/README.md`).

Notes:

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

Rough effort: ZfsFilesystem and the Pkg additions medium; PF and
especially Jail large.

## Less central

- DTrace (libdtrace: large, no stable API)
- Wireless (net80211, wlan interfaces)
- CAM / SMART disk health
- iSCSI targets (ctld) and NFS exports
- libucl configuration (no header in base), libxo output, ktrace(2),
  hwpmc (libpmc), labeled MAC policies (mac(3))

## Still open in covered areas

pf Ethernet anchors, `binat-to` on filter rules and ALTQ; ng_ksocket
`accept` and socket options; watching interface and address changes.

## Suggested order

Networking and storage: **lagg and carp** (6), **ipfw** (7), then **GEOM**
(8) for disks, memory disks and GELI. For jail hosting: ZfsFilesystem,
the Pkg additions, Jail, then PF.
