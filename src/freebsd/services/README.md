# Service processes

The risky parts of the library as separate processes with an **nvlist-only
API**, the model of libcasper's `system.*` services. A caller never runs the
parser, the downloader, libzfs or libpkg itself: it asks a service process over
a [privsep](../privsep/README.md) edge and gets typed values or descriptors
back. Nothing on the wire is a path or a shell string the service would
interpret; the messages are plain libnv nvlists, so a C client can speak them
too.

```crystal
require "freebsd/services"          # all of them, or one at a time:
require "freebsd/services/archive"
```

## Services

| Service | What it does | Confinement | Notes |
| --- | --- | --- | --- |
| [`archive`](archive/README.md) | libarchive reading untrusted tar, cpio, zip, ISO 9660 archives and xz, zstd, gzip streams | Capsicum, no privileges | arguments are descriptors and values, never paths |
| [`release`](release/README.md) | downloads, verifies and unpacks release VM images from allowed mirrors | `sandbox false` (needs the network) | writes into a directory descriptor the client gave |
| [`cloud_init`](cloud_init/README.md) | builds the nuageinit NoCloud seed ISO and re-arms a cloned disk | Capsicum, no privileges | |
| [`rc_conf`](rc_conf/README.md) | reads and edits `rc.conf` and `rc.conf.d` of a host, jail or mounted clone | Capsicum, through directory descriptors | variable and file allow-lists, narrowed per connection |
| [`rc_service`](rc_service/README.md) | starts, stops, reloads and queries rc scripts like `service(8)` | `sandbox false` (runs rc scripts) | allow-lists for services and actions |
| [`host`](host/README.md) | memory, CPU, load, disk counters, kernel memory zones, per-process usage | `sandbox false`, unprivileged (sysctl, libdevstat and libmemstat do not work in capability mode) | read-only |
| [`unbound`](unbound/README.md) | controls local-unbound: local zones and records, persisting a zone to `conf.d` | Capsicum, control socket and `conf.d` as descriptors | suffix, type, TTL and count limits |
| [`zfs`](zfs/README.md) | ZFS volume templates, clones and snapshots below a prefix | `sandbox false` (needs `/dev/zfs`, root) | policy with a prefix and size limits |
| [`zfs_filesystem`](zfs_filesystem/README.md) | jail roots: clones of template snapshots, quotas, snapshots, trash and purge | `sandbox false` (needs `/dev/zfs`, root) | prefix, template and trash datasets, name pattern, quota and dataset limits; only filesystems it created |
| [`pkg`](pkg/README.md) | installs packages from an allow-list | `sandbox false` (libpkg and package scripts, root) | names, repositories and limits in a policy |
| [`switch`](switch/README.md) | a bridge and one tap per guest, owned by interface description | `sandbox false` (root: kldload, sysctl, interfaces) | owner and tap patterns, tap limit |
| [`pf`](pf/README.md) | port forwards of guests, inbound passes and binats of jails in one pf anchor, typed rules only | `sandbox false` (root, `/dev/pf`) | network, reserved ports, forward limit |
| [`console`](console/README.md) | captures guest serial consoles: ring buffer, log, events, typing, login | Capsicum, descriptors only | history, console and typing limits |
| [`bhyve`](bhyve/README.md) | runs bhyve guests: builds the spec itself, checks the tap, supervises, rctl | `sandbox false` (root: vmm, nmdm, rctl, zvols) | name, CPU, memory, guest and seed limits |
| [`mount`](mount/README.md) | nullfs shares into a jail and the linuxulator mounts | `sandbox false` (root: nmount) | source and target prefixes, filesystem types, mount limit; no symlinks, root-owned parents |
| [`files`](files/README.md) | installs rendered bytes at allow-listed paths below a jail root | `sandbox false` (root: writes files owned by other users) | root prefixes, path rules with modes, owners and size; no symlinks, root-owned parents |
| [`accounts`](accounts/README.md) | users, groups and ssh keys below a jail root (the Users service of the roadmap) | `sandbox false` (root: pwd_mkdb, chown) | root prefixes, name patterns, uid and gid ranges, homes, shells, key types; only the owned id ranges are touched, no links in `etc`, no edit while a jail runs |
| [`jail`](jail/README.md) | creates, supervises and removes jails: builds the jail itself, runs the fixed rc scripts, limits with rctl and cpuset, epair into the vnet | `sandbox false` (root: jail_set, jail_attach, nmount, rctl) | name, host name, root, CPU, memory, process and jail limits, allow-list of extra parameters; only jails it created (`meta.owner`) |
| [`sqlite`](sqlite/README.md) | a SQLite database (WAL mode) in its own process | Capsicum, database directory as a descriptor | one session per client, migrations, allowed statements only |

Every service **denies everything** until its handler is given allow-lists
(a `Policy`, name patterns, directories). Each has a `THREAT.md` next to its
README with its findings, the controls in place and what remains; the
threat model and the rules they follow are in the root
[`THREAT.md`](../../../THREAT.md).

Services marked `sandbox false` need what capability mode forbids: opening
paths (`/dev/zfs`, `/dev/pf`, `rc.conf`), `kldload`, creating sockets for
interface ioctls, exec (pkg scripts, rc scripts, bhyve) or new network
connections (`release`, which could only use Casper DNS and still connects).
They run as small, hardened processes (`harden`) and are policy-checked; the
Capsicum ones (`archive`, `cloud_init`, `rc_conf`, `unbound`, `console`,
`sqlite`) need only descriptors.

## Running a service

Each service is a library class (`Api`, `Server` or `Handler`, plus a typed
`Api::Client`). Two ways to run it:

- **As a process of a graph**, from `Sandbox.define`. The process enters
  capability mode, or skips it with `sandbox false` where the service needs
  `/dev/zfs`, exec or the network (that is logged loudly):

  ```crystal
  FreeBSD::Sandbox.define do
    talks_to :zfs
    process :zfs do
      sandbox false
      serves FreeBSD::Services::Zfs::Api, with: -> { FreeBSD::Services::Zfs::Server.new(policy) }
    end
  end
  FreeBSD::Sandbox.zfs.list("")        # the typed client
  ```

- **As a standalone daemon** on a Unix socket, with `Privsep::Daemon`: peer
  uid and group allow-lists, socket mode and directory checks are done for you.

  ```crystal
  FreeBSD::Privsep::Daemon.run(FreeBSD::Services::Zfs::Api, -> { server },
    socket: "/var/run/zfs-service/zfs.sock", allow_uids: [0], mode: 0o660)
  zfs = FreeBSD::Services::Zfs::Api::Client.connect("/var/run/zfs-service/zfs.sock", server_uid: 0)
  ```

Handlers that hold per-connection state (descriptors, a narrowed allow-list, a
database session) are built per client with a factory and release their state
in `on_edge_closed`. Each README shows its service's own launch code.

## Tests

`spec/services/` has a spec per service and `*_launch_spec.cr` files that start
the services both ways, in a `Sandbox.define` fixture and as a daemon.
