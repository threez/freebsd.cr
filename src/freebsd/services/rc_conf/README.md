# FreeBSD::Services::RcConf

A service that reads and edits `rc.conf` and `rc.conf.d` of a target (the
host, a jail, a mounted clone) through the directory descriptors of the
target's `/etc` and `/usr/local/etc`, in Capsicum capability mode. The client
speaks nvlist only; the handler decides which variables and files it may
touch. It reuses `FreeBSD::RC::Conf` (parser, quoting, atomic write) on top of
descriptor-rooted `SafeFS`.

```crystal
require "freebsd/services/rc_conf"
```

## API

A `file` is an absolute path as the target sees it; `nil` is `/etc/rc.conf`.
With `service`, the file is `/etc/rc.conf.d/<service>` (`file` is ignored).

| Command | Arguments | Returns |
| --- | --- | --- |
| `get` | `name`, `file : String?` | the value in that file alone, or nil |
| `set` | `name`, `value`, `file : String?`, `service : String?` | true when the file changed |
| `delete` | `name`, `file : String?`, `service : String?` | true when something was removed |
| `enabled` | `service` | whether `<service>_enable` is YES (rc.conf files and rc.conf.d) |
| `load` | `service : String?` | `Variables` (`values`): what rc.subr sees, only the allowed names |

Errors (`Api::...`): `Denied(what, name)` (`what` is `variable`, `file` or
`write`), `Invalid(reason)` (a bad name, `..`, a path outside the two
directories, a value that is too long), `Failed(reason)` (a symlink in the way,
a file that is not regular, a missing right).

## Configuration (`Server.new(etc, local_etc = nil, ...)`)

| Option | Default | Meaning |
| --- | --- | --- |
| `etc` | required | directory descriptor of the target's `/etc` |
| `local_etc` | nil | directory descriptor of the target's `/usr/local/etc` |
| `variables` | `[]` | names that may be read, set, deleted: exact or with `*` (`"*_enable"`, `"ifconfig_*"`) |
| `files` | `[]` | paths: exact or with `*` inside one component (`"/etc/rc.conf"`, `"/etc/rc.conf.d/*"`) |
| `write` | false | `set` and `delete` |
| `max_value` | 4096 | the longest value `set` takes |

An empty configuration allows nothing. The handler works on its own
duplicates of the descriptors, limited to `READ_RIGHTS` (a read-only handler)
or `WRITE_RIGHTS`; the caller's descriptors are not changed or closed.

The paths are normalised (`//etc/./rc.conf` is `/etc/rc.conf`) before they are
matched; `..` is refused. `load` and `enabled` read the files rc.subr reads
(`/etc/defaults/rc.conf`, `rc_conf_files`, `rc.conf.d`) below the two
descriptors, and return only allowed variable names.

Choose the variable patterns with care: `<service>_flags`, `_program`, `_env`,
`_user`, `_chroot` change what a service runs as root the next time it
starts. Prefer exact names or `*_enable`.

## How to start it

```crystal
etc = File.open("/mnt/clone/etc")
local = File.open("/mnt/clone/usr/local/etc")
server = FreeBSD::Services::RcConf::Server.new(etc, local,
  variables: ["*_enable", "hostname"], files: ["/etc/rc.conf", "/etc/rc.conf.d/*"], write: true)
a, b = UNIXSocket.pair(Socket::Type::SEQPACKET)
FreeBSD::Privsep::Edge.new(b, peer: "main", local: "rc-conf", dispatcher: server).start
client = FreeBSD::Services::RcConf::Api::Client.new(FreeBSD::Privsep::Edge.new(a, peer: "rc-conf", local: "main").start)
client.set("sshd_enable", "YES", nil, nil)
```

In a `Sandbox.define` graph, subclass `Server` with a no-argument constructor
that takes the descriptors from the process's `open`/`directory` resources
(opened before `cap_enter`) and the allow-lists from constants.

## Confinement

Capsicum capability mode (`cap_enter`), unprivileged except for what the files
need (root, to write `/etc` of a clone). It never opens a path: every access is
`openat`, `fstatat`, `unlinkat`, `renameat` below the two descriptors (a
hostile symlink in the target cannot lead out; `SafeFS` refuses symlinks, the
kernel confines the lookup). In capability mode a path open fails with
`Not permitted in capability mode`. A write needs `WRITE_RIGHTS` on the
descriptors (read, write, seek, create, fsync, lookup, fchmod, fchown, fstat,
mkdirat, unlinkat, renameat source/target).

## Security

Threats, controls and residual risks: [THREAT.md](THREAT.md).
