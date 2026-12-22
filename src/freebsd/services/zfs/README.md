# FreeBSD::Services::Zfs

A privileged service for **ZFS volume templates, clones and snapshots**: a
process that holds `/dev/zfs` (root) and answers a small nvlist API, so the
program that provisions machines never needs ZFS rights itself. It wraps
`FreeBSD::ZFS` (`Template`, `Volume#grow_to`, `#dependents`,
`#rollback_blockers`, `Snapshot`); the logic lives there, this module adds the
API, the allow-list and the limits.

```crystal
require "freebsd/services/zfs"

policy = FreeBSD::Services::Zfs::Policy.new(
  prefix: "tank/vm",               # required: no prefix, everything is denied
  max_volume_size: "100G",
  max_datasets: 200,               # volumes + snapshots below the prefix
  operations: FreeBSD::Services::Zfs::Policy::ALL_OPERATIONS)
server = FreeBSD::Services::Zfs::Server.new(policy)
```

`Server.new` without a policy denies everything.

## API (`FreeBSD::Services::Zfs::Api`)

The generated `Api::Client` is the typed client; `Api::Handler` is what
`Server` subclasses. Lists are `Array(Entry)` (`kind`, `name`, `managed`) and
snapshot-to-clones maps are `Hash(String, Array(String))`. Sizes are zfs(8)
size strings (`"20G"`, `"512M"`, `"4096"`).

| Command | Arguments | Returns | What it does |
| --- | --- | --- | --- |
| `create_template` | `name`, `size`, `snapshot` | `nil` | Creates a sparse `volmode=dev` volume and its golden snapshot |
| `create_template_from` | `name`, `size`, `snapshot`, `image : IO::FileDescriptor` | `nil` | Same, first filling the device from the descriptor the client passes |
| `clone` | `template`, `target`, `size` (`""` = template size) | `nil` | `Template#clone`: writable clone, grown, device node ready |
| `snapshot` | `volume`, `name` | `nil` | `volume@name` |
| `rollback_blockers` | `volume`, `snapshot` | `Hash(String, Array(String))` | Snapshots a rollback would destroy that have clones, with their clones |
| `grow` | `volume`, `size` | `nil` | `Volume#grow_to` (never shrinks) |
| `destroy` | `name` (volume or `volume@snap`) | `nil` | Destroys a managed volume (with its snapshots), or one snapshot |
| `list` | `prefix` (`""` = the configured prefix) | `Array(Entry)` | Volumes and filesystems at and below the prefix; `managed` is the marker |
| `dependents` | `volume` | `Hash(String, Array(String))` | snapshot name to clone names, for snapshots that have clones |
| `exists` | `name` (volume or `volume@snap`) | `Bool` | True when it exists and is managed (a snapshot through its volume); never an error, never logged. Behind `List` |
| `rollback` | `volume`, `snapshot` | `nil` | `zfs rollback -r` of a managed volume: newer snapshots are destroyed (`Busy` when one has clones) |
| `promote` | `volume` | `nil` | `zfs promote` of a managed clone whose origin volume is managed and below the prefix |
| `destroy_deferred` | `snapshot` (`volume@name`) | `nil` | `zfs destroy -d`: a snapshot clones still need goes with the last clone |
| `clone_snapshot` | `snapshot` (`volume@name`), `target`, `size` | `nil` | Clone of any snapshot of a managed volume (not only a golden one), grown, device ready |
| `snapshots` | `volume` | `Array(SnapshotInfo)` | `name`, `created`, `used`, `referenced`, `clones` (inside the prefix), `defer_destroy`, `managed` |
| `usage` | `name` (`""` = the pool of the prefix) | `Usage` | `used`, `referenced`, `available` of a dataset at or below the prefix, or of the pool |
| `adopt` | `name` | `nil` | Sets the managed marker on an existing volume below the prefix |

`create_template` and `create_template_from` are two commands because the
`Privsep.service` DSL has no optional descriptor argument. The descriptor is
read at most `size` bytes; more data than the volume holds fails with
`LimitExceeded("image_size")` and the half-made volume is destroyed again.
The service opens the zvol itself (`/dev/zvol/<validated name>`); no client
path is ever opened.

The service logs `Busy`, `Failed` and unmapped errors only; `NotFound`, `Exists`,
`Denied`, `Invalid` and `LimitExceeded` describe the client's request and are
not logged.

Declared errors (the client re-raises them as the same class; only the fields
cross the wire, never a message): `Denied(reason)` with reason `unconfigured`,
`operation`, `prefix`, `unmanaged`, `kind`; `Invalid(reason)` (`name`,
`snapshot name`, `size`, `image`, `rejected`); `LimitExceeded(limit)`
(`volume_size`, `datasets`, `image_size`); `NotFound(name)`, `Exists(name)`,
`Busy(name)`; `Failed(operation)`. libzfs's own message goes to the service's
stderr only.

## Limits and allow-lists (`Policy`)

| Setting | Default | Meaning |
| --- | --- | --- |
| `prefix` | none | Datasets must be **strictly below** it (component-wise: `tank/vmx` is not below `tank/vm`). None: everything denied |
| `operations` | none | `CreateTemplate`, `Clone`, `Snapshot`, `RollbackBlockers`, `Grow`, `Destroy`, `List`, `Dependents`, and for snapshot handling `Rollback`, `Promote`, `DeferredDestroy`, `CloneSnapshot`, `Snapshots`, `Usage`, `Adopt` |
| `max_volume_size` | 0 | Largest volume (create, clone, grow); 0 denies sizing |
| `max_datasets` | 0 | Volumes and snapshots below the prefix, counted before every create, clone and snapshot |

`Policy::ALL_OPERATIONS` is the original eight operations and stays that;
`Policy::SNAPSHOT_OPERATIONS` is `Rollback`, `Promote`, `DeferredDestroy`,
`CloneSnapshot`, `Snapshots` and `Usage` (what a VM manager with snapshots
needs). `Adopt` is in neither: whoever may call it can claim any volume below
the prefix, so enable it by name, for a setup step.

Fixed by design, not configurable: only volumes are handled (a filesystem is
`Denied("kind")`); nothing is ever mounted, sent, received or renamed; no
`recursive` or `force` options exist (a rollback always destroys the newer
snapshots, as `zfs rollback -r`).

Names are validated before libzfs is touched (`Policy`, pure and unit
tested): a dataset path is components of `[A-Za-z0-9_.:-]` (first character a
letter, digit or `_`), no empty component, no `.` or `..`, no `@`, `#`, `%`
or NUL, at most 200 bytes. Snapshot names are one such component.

### Managed datasets

Everything the service creates carries the user property
`freebsd.cr:managed=zfs-service` (set at creation, `local` source); template
volumes also carry `freebsd.cr:template=<snapshot>`. `grow`, `snapshot`,
`destroy`, `clone`, `rollback`, `promote`, `destroy_deferred` and `clone_snapshot`
refuse (`Denied("unmanaged")`) a volume without a local marker, so datasets
created by an administrator under the same prefix are safe from a client
(unless `Adopt` is enabled and used). `clone` only accepts a template (a volume with the
`template` property).

## Starting it

The service is a library class: a launcher builds the `Server` and serves an
`Edge` (see the [privsep README](../../privsep/README.md)).

As a process of a `Sandbox.define` graph (a root process without `cap_enter`):

```crystal
FreeBSD::Sandbox.define do
  talks_to :zfs
  process :zfs do
    sandbox false # libzfs needs /dev/zfs and the zvol nodes by path
    serves FreeBSD::Services::Zfs::Api, with: -> {
      FreeBSD::Services::Zfs::Server.new(FreeBSD::Services::Zfs::Policy.new(
        prefix: "tank/vm", max_volume_size: "100G", max_datasets: 200,
        operations: FreeBSD::Services::Zfs::Policy::ALL_OPERATIONS))
    }
  end
end
FreeBSD::Sandbox.zfs.list("") # typed client
```

No subclass is needed: `Server` takes the `Policy`. Standalone, on a Unix
socket (peer uid/group allow-list, socket mode and directory checks are done
by `Privsep::Daemon`):

```crystal
server = FreeBSD::Services::Zfs::Server.new(policy) # one shared server: its lock serialises requests
FreeBSD::Privsep::Daemon.run(FreeBSD::Services::Zfs::Api, -> { server },
  socket: "/var/run/zfs-service/zfs.sock", allow_uids: [0], allow_gids: [vm_gid], mode: 0o660)
zfs = FreeBSD::Services::Zfs::Api::Client.connect("/var/run/zfs-service/zfs.sock", server_uid: 0)
```

`spec/services/zfs/launch_spec.cr` builds a fixture that starts the service
both ways (see Tests).

## Confinement

The process stays **root, without `cap_enter`**. Reasons: libzfs opens
`/dev/zfs` itself, by path, when it is first used (not a descriptor the
launcher could hand over), and the zvol device nodes are opened *by path*
(`/dev/zvol/<name>`) after the service has started, for volumes that did not
exist at start. Capability mode forbids `open(2)` of new paths, so the
service would need a redesign of libzfs's initialisation (not attempted, and
not verified here). What contains it instead: the narrow
API (no path, no property, no flag crosses the wire), the policy checks
before any libzfs call, the managed marker, the privsep `Guard` limits on the
edge (rate, in-flight limit and the error budget: `Denied`, `LimitExceeded`,
`NotFound`, `Exists` and `Busy` are `benign: true` and do not spend it, but
malformed requests (`Invalid`) and libzfs failures (`Failed`) do), and `Privsep.harden!` (no ptrace, no core dumps).

## Tests

- `spec/services/zfs/policy_spec.cr`: the pure validation (names, `..`, `@`,
  `#`, NUL, prefix containment, sizes, limits, default-deny).
- `spec/services/zfs/server_spec.cr`: the server over an in-process edge pair:
  an empty configuration denies every rpc, only enabled operations run, names
  outside the prefix and bad sizes are refused before libzfs, the error-rate
  trap (driven with malformed names, since refusals are benign). No ZFS pool
  needed.
- `spec/services/zfs/launch_spec.cr`: a fixture binary starts the service as a
  `Sandbox.define` process (`sandbox false`) and through `Privsep::Daemon`, with
  a policy that allows nothing, so it needs no root and no pool; it checks the
  typed errors, the privileged-process notice and the daemon peer check.
- `spec/services/zfs/server_root_spec.cr`: the real thing on the file-backed
  pool of `spec/zfs/spec_helper.cr` (template from a descriptor, clone, grow,
  snapshot, dependents, destroy, busy template, unmanaged volume, oversized
  image, dataset limit). Self-skips unless FreeBSD and root.

See [THREAT.md](THREAT.md).
