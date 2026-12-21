# FreeBSD::OCI

Run OCI bundles (`config.json` plus a root filesystem) as FreeBSD jails, the
way `sysutils/ocijail` does for podman. Pure Crystal over `FreeBSD::Jail`,
`Mount`, `Devfs`, `Rctl`, `Cpuset` and `Net`; no shelling out.

```crystal
require "freebsd/oci"

config = FreeBSD::OCI::Config.from_file("/bundles/web/config.json")
conversion = FreeBSD::OCI.convert(config, "web", "/bundles/web")
conversion.warnings.each { |warning| puts warning }
conversion.spec # => FreeBSD::Jail::Spec (mounts, devfs rules, rctl limits)

runtime = FreeBSD::OCI::Runtime.new("/var/run/my-oci")
runtime.create("web", "/bundles/web") # persistent jail + mounts, nothing runs
runtime.start("web")                  # runs process.args in the jail
runtime.state("web").status           # => running
runtime.kill("web", "TERM")
runtime.wait_stopped("web", 5.seconds)
runtime.delete("web")                 # jail, mounts, devfs ruleset, rctl rules, state
```

Parsing and conversion need no privileges and run on any platform. The
lifecycle needs root on the host; `start` needs `-D without_mt`
(see `Jail::Handle#spawn`).

## Config

`Config.parse(text)` / `Config.from_file(path)` give typed structs
(`std` JSON): `oci_version`, `process` (`args`, `env`, `cwd`, `user`,
`terminal`, `rlimits`, `capabilities`), `root`, `hostname`, `domainname`,
`mounts`, `hooks`, `annotations`, `linux.resources` and the `freebsd`
section. Unknown keys are kept (`json_unmapped`) and reported as warnings
by the conversion. Errors: `ParseError` (bad JSON or type),
`UnsupportedVersionError` (not 1.x), `InvalidConfigError` (empty
`process.args`, relative paths, escaping mount destinations, bad modes).

`Config.from_file` reads a regular file of at most 4 MiB (`Config::MAX_SIZE`);
a symlink, FIFO or device is refused.

## Policy

A config.json is written by whoever built the bundle, so it is untrusted
input. `OCI.convert(config, id, bundle, policy)` and `Runtime.new(root, policy)`
take a `Policy`; the default one is restrictive and raises `PolicyError` (an
`InvalidConfigError`) for anything that reaches into the host:

- `root.path` and bind mount sources must be below the bundle (symlinks are
  resolved first); `/` is refused. Grant more with `root_prefixes:` and
  `bind_sources:`. Bind mounts get `nosuid` whatever the config says.
- No `allow.*` permission (grant with `allow_permissions: ["raw_sockets"]`),
  no host interface in the vnet (`interfaces:`), no parent jail, no fixed jid,
  no shared SysV IPC, `enforce_statfs` of at least 2.
- devfs: only the rulesets in `devfs_rulesets:` (default `[4]`), never
  ruleset 0, no own devfs rules (`devfs_rules: true`) and no `freebsd.devices`
  other than those matching `devices:`.

`Policy.trusted` grants everything: use it only for configs nobody else can
edit. Checking happens at conversion; the bundle is converted again by `start`.

## Conversion

`FreeBSD::OCI.convert(config, id, bundle)` returns a `Conversion`:
`spec` (a `Jail::Spec`, not yet created), `process` (a `ProcessPlan`),
`warnings`, `parent`, `root`. It touches nothing on the system.

| OCI | Jail |
| --- | --- |
| `root.path` (relative to the bundle) | `path` |
| `hostname`, `domainname` | `host.hostname`, `host.domainname` |
| mount `bind` / `rbind` / `nullfs` (source relative to the bundle) | nullfs (`ro`, `nosuid`, `noexec`, ...) |
| mount `tmpfs` (`size=` with k/m/g, `mode=`, `uid=`, `gid=`, `nr_inodes=`) | tmpfs |
| mount `devfs` (`ruleset=N`), `fdescfs`, `procfs` / `proc` | devfs, fdescfs, procfs |
| `freebsd.jail` and `org.freebsd.jail.*` annotations | `host`, `ip4`/`ip6` (+ `.addr`), `vnet`, `allow.*`, `sysv*`, `enforce_statfs`, `jid` |
| `freebsd.devices`, `freebsd.devfs` | `devfs_rules` (the mount's ruleset) |
| `freebsd.network` | `vnet`, `vnet_interface`, `loopback`, `default_route` |
| `linux.resources` or `freebsd.resources`: `memory.limit` | rctl `vmemoryuse` |
| `cpu.quota` / `cpu.period` | rctl `pcpu` (percent of one core, at least 1) |
| `cpu.cpus` | `cpus` (cpuset) |
| `pids.limit` | rctl `maxproc` |

Without a vnet or addresses the jail shares the host's IPv4 and IPv6
stacks (`ip4=inherit ip6=inherit`). Annotations override `freebsd.jail`.
The parent jail (`org.freebsd.parentJail`, `freebsd.jail.parent`) is
kept by name in `Conversion#parent`; `Runtime#create` resolves it to a jid.

### Warnings

Nothing the config asks for is dropped silently. Each `Warning` has a
`kind` (`Unsupported`: not applied; `Ignored`: harmless to drop;
`Approximated`: applied differently), the JSON-path `field` and a message.
Reported: Linux-only mount types (`sysfs`, `cgroup`, `devpts`, `mqueue`,
unknown ones), unknown mount options, `root.readonly`, `hooks` (not run),
`process.terminal`, `capabilities`, `rlimits`, `noNewPrivileges`, other
`linux.*` keys (namespaces, seccomp, ...), unknown `resources` keys
(`memory.swap`, `cpu.shares`, `blockIO`, ...), unknown jail settings and
annotations, devfs rules without a devfs mount, and every top-level key
of other platforms (`windows`, `solaris`, `vm`).

## Runtime

The state root must be a real directory owned by the user running the runtime
(or root) and not writable by group or others (it is created 0700); the lock
file is opened without following symlinks; `state.json` is read as a regular
file of at most 1 MiB and must name the container it belongs to. Otherwise
`Error` is raised. `running` is only reported when the jail's process list
could be read and holds the recorded pid; if it cannot be read, `Error` is
raised instead of guessing.

State of container `id` lives in `<root>/<id>/state.json` (default root
`/var/run/freebsd-oci`; the first fields are the runtime-spec state object,
`State#to_oci_json` prints exactly that). Operations on one id are
serialised with `<root>/<id>.lock` (`flock`).

- `create(id, bundle)`: converts (under the policy), creates mount points,
  defines the devfs ruleset and rctl limits, mounts, creates the persistent
  jail. Status `created`. A container id that is already a jail's name is
  refused up front (`AlreadyExistsError`), and only a jail this call created
  is ever removed on failure; its mounts, devfs ruleset and rctl rules are
  undone. Mount points are created with `openat(2)` from a descriptor of the
  root (no symlink is followed, one anywhere on the way is refused) and the
  destination is walked again right before each mount, with the mounts made so
  far in place. This closes the check-then-create race; the final `nmount(2)`
  still resolves its path by name, so the guarantee is "no symlink was there a
  moment before", not an atomic mount. Do not let untrusted users write into
  the rootfs or into volumes while a container is being created.
- `start(id, input:, output:, error:)`: runs the process in the jail
  (daemonised, so it survives the caller). As root of the jail with no
  extra groups or umask it uses `Handle#spawn` (exec errors are raised and
  the container stays `created`); otherwise a forked child drops to
  `user.uid`/`gid`/`additionalGids`, applies `umask` and execs. Status `running`.
- `kill(id, signal, all:)`: signal by `Signal`, number or name
  (`"TERM"`, `"SIGKILL"`); `all: true` signals every process of the jail.
- `state(id)`, `list`: a `running` container whose process has gone
  (pid, jail, `waitpid` for our own zombies) is recorded as `stopped`.
- `delete(id, force:)`: removes the jail, unmounts, clears the devfs
  ruleset, removes the rctl rules, deletes the state. A `running`
  container needs `force`. If a step fails the others still run and the
  state is kept, so `delete` can be repeated.

Errors: `InvalidIdError` (ids are jail names: letters, digits, `_`, `-`,
not only digits), `NotFoundError`, `AlreadyExistsError`, `StatusError`.

## Notes and quirks

- ocijail's `config.json` handling (checked against the binary's strings):
  jail settings come from `org.freebsd.jail.*` annotations (`allow.<perm>`
  true/false, `vnet`, `ip4.addr`, `ip6.addr`, `jid`, `sysvmsg|sem|shm`) and
  `org.freebsd.parentJail`; mounts support `bind`/`nullfs`, `tmpfs`,
  `devfs`, with file bind mounts. This module accepts the same and adds
  the `freebsd` section.
- The `freebsd` section: the runtime-spec's FreeBSD platform fields
  (`jail`, `devices`) are implemented from memory of the spec, camelCase
  with the jail(8) spelling as an alias; `freebsd.devfs`, `freebsd.network`
  and `freebsd.resources` are extensions of this module.
- rctl cannot deny `memoryuse` (resident set), so `memory.limit` is applied
  as `vmemoryuse` (address space), which can be stricter for programs that
  reserve address space.
- Hooks, pty consoles (`terminal`), `root.readonly` and rlimits are not
  implemented (warnings).

## Security

Threats considered, the controls in place and the review findings for this module: [THREAT.md](THREAT.md).
