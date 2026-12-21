# FreeBSD::Services::Pkg

A privileged service that **installs packages from an allow-list**: a root
process that answers a small nvlist API, so the program that provisions a
host or a jail never runs libpkg (and the package scripts) itself. It wraps
`FreeBSD::Pkg.ensure` (sanitised environment, advisory lock, solver); the
logic lives there, this module adds the API, the allow-lists and the limits.

```crystal
require "freebsd/services/pkg"

policy = FreeBSD::Services::Pkg::Policy.new(
  names: ["curl", "git", "py3*-requests"],  # exact names or globs; empty denies all
  repositories: ["FreeBSD"],                # enabled repositories must all be listed
  max_packages: 8,                          # names per call
  operations: FreeBSD::Services::Pkg::Policy::ALL_OPERATIONS,
  target: FreeBSD::Services::Pkg::Target.new(jail: "web")) # or chroot: "/jails/base"; none = the host
server = FreeBSD::Services::Pkg::Server.new(policy)
server.enter_target! # once, before serving
```

`Server.new` without a policy denies everything.

## API (`FreeBSD::Services::Pkg::Api`)

The generated `Api::Client` is the typed client; `Api::Handler` is what
`Server` subclasses. Name lists are `Array(String)`.

| Command | Arguments | Returns | What it does |
| --- | --- | --- | --- |
| `ensure_installed` | `names` | `Array(String)`, the names installed | `Pkg.ensure`: installs the missing packages with their dependencies; emits `progress` |
| `installed` | `names` | `Array(String)`, the installed subset | local database lookup |
| `update_catalog` | none | `nil` | refreshes the enabled repositories; emits `progress` |

The names stay `ensure_installed` and `installed`: `ensure` is a Crystal
keyword (the generated `Client` and `Handler` define it as a method) and the
wire op names are `[A-Za-z0-9_.-]`, so a `?` cannot be part of one.

| Event | Fields | Meaning |
| --- | --- | --- |
| `progress` | `kind`, `package`, `current`, `total` | A libpkg event in snake case (`fetch_begin`, `install_begin`, `install_finished`, `progress_tick`, `update_add`, ...). Byte ticks are sent when the whole percent changes. Free-text messages are not forwarded |

Declared errors (only the fields cross the wire): `Denied(reason)` with reason
`unconfigured`, `operation`, `name`, `repository`, `target`; `Invalid(reason)`
(`name`, `no packages`); `LimitExceeded(limit)` (`packages`); `Failed(operation)`
(libpkg's message goes to the service's stderr only).

## Limits and allow-lists (`Policy`)

| Setting | Default | Meaning |
| --- | --- | --- |
| `names` | empty | Package names or globs (`*`, `?` only). A request naming anything else is `Denied("name")`; **every** name is checked before anything is installed |
| `repositories` | empty | Names of the allowed repositories. libpkg installs from any enabled repository, so every *enabled* repository must be on the list or `ensure_installed` and `update_catalog` refuse (`Denied("repository")`) |
| `max_packages` | 0 | Names per call |
| `operations` | none | `Ensure`, `Installed`, `UpdateCatalog` |
| `target` | the host | A jail (`Jail.enter`) or a chroot (`Privdrop.chroot`), fixed at construction |

Client names must match `[A-Za-z0-9_][A-Za-z0-9_.+-]*` (no leading `-`, no
glob characters, no `/`, `@` or whitespace, at most 200 bytes) before the
allow-list is looked at. There is no argument that carries a path, a
repository, a jail or an option: the only input is a list of package names.

**Dependencies are not on the allow-list.** `ensure_installed` installs the
dependencies of an allowed package, whatever their names (as `pkg install`
does). The allow-list limits what a client can ask for, not what an allowed
package pulls in. See [THREAT.md](THREAT.md) (SP-1).

### Target

`enter_target!` enters the jail or chroot once (irreversible, like
`Jail.enter`) and the server refuses every request with `Denied("target")`
until then. Pkg then reads the database and runs package scripts inside it.
Prefer a jail; a chroot must contain what libpkg needs (`/var/db/pkg`, the
repository configuration, certificates, `/dev` as the scripts need).

## Starting it

As a process of a `Sandbox.define` graph (root, `sandbox false`; the factory
runs in the child, so the target is entered there), no subclass needed:

```crystal
FreeBSD::Sandbox.define do
  talks_to :pkg
  process :pkg do
    sandbox false # pkg runs scripts, writes /var/db/pkg, fetches
    serves FreeBSD::Services::Pkg::Api, with: -> {
      server = FreeBSD::Services::Pkg::Server.new(policy)
      server.enter_target! # a jail or chroot, if the policy has one
      server
    }
  end
end
pkg = FreeBSD::Sandbox.pkg
pkg.on_progress { |kind, package, _current, _total| puts "#{kind} #{package}" }
installed = pkg.ensure_installed(["curl", "git"]) # => the names that had to be installed
```

Standalone, on a Unix socket (`Privsep::Daemon` checks the peer's uid/groups
and makes the socket safely). libpkg is one process-wide state, so give every
client the same `Server`:

```crystal
server = FreeBSD::Services::Pkg::Server.new(policy)
server.enter_target!
FreeBSD::Privsep::Daemon.run(FreeBSD::Services::Pkg::Api, -> { server },
  socket: "/var/run/pkg-service/pkg.sock", allow_uids: [0], allow_gids: [admin_gid], mode: 0o660)
pkg = FreeBSD::Services::Pkg::Api::Client.connect("/var/run/pkg-service/pkg.sock", server_uid: 0)
```

`Denied`, `LimitExceeded` are `benign: true` (expected refusals do not spend
the error budget); `Invalid` and `Failed` do. `spec/services/pkg/launch_spec.cr`
starts both launches with a fake backend.

## Confinement

The process stays **root, without `cap_enter`**. Reasons: pkg runs package
scripts (fork/exec), writes under `/var/db/pkg`, `/var/cache/pkg` and the
installation prefix, fetches from the network, and opens paths it only learns
while it works. None of that works in capability mode. What contains it
instead: the target (jail or chroot), the allow-lists, the environment
sanitising of `Pkg.init` (`PKG_*`, `SSL_*`, `REPOS_DIR`, ... removed), the
privsep `Guard` limits on the edge and `Privsep.harden!`.

## Tests

- `spec/services/pkg/policy_spec.cr`: globs, name validation, limits,
  repository check, `Target`, default-deny (pure).
- `spec/services/pkg/server_spec.cr`: the server over an edge pair with a fake
  `Backend`: installs and reports, denies names/repositories/operations/target
  without calling the backend, progress events.
- `spec/services/pkg/launch_spec.cr`: a fixture binary starts the service as a
  `Sandbox.define` process (`sandbox false`) and through `Privsep::Daemon`, with a
  fake `Backend` (no root, no database).
- `spec/services/pkg/libpkg_spec.cr`: the libpkg backend against the real
  database (read-only). Self-skips unless FreeBSD, root, a readable pkg
  database and `FREEBSD_CR_PKG_SPECS=1` (a fresh CI VM has no lockable
  database, see `spec/pkg`).

See [THREAT.md](THREAT.md).
