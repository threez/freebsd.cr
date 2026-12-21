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
| `load` | `service : String?` | `Hash(String, String)`: what rc.subr sees, only the allowed names |
| `limit_variables` | `names : Privsep::NameList` | narrows the variables of the handler (concrete names the configuration allows; never widens) |
| `limit_files` | `files : Privsep::NameList` | narrows the files of the handler (absolute paths the configuration allows) |

Errors (`Api::...`): `Denied(what, name)` (`what` is `variable`, `file` or
`write`; benign: it does not spend the error budget), `NotCapable(reason)` (a `limit_*` that would widen; benign), `Invalid(reason)` (a bad name, `..`, a path outside the two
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

As a sandboxed process of a `Sandbox.define` graph: the target directory is a
`directory` directive (opened before `cap_enter`, with exactly the rights the
handler needs: `RcConf.directory_rights(write)`) and the handler comes from a
factory, no subclass:

```crystal
FreeBSD::Sandbox.define do
  talks_to :conf
  process :conf do
    directory etc, "/mnt/clone/etc", rights: FreeBSD::Services::RcConf.directory_rights(true), exact_rights: true
    serves FreeBSD::Services::RcConf::Api, with: -> {
      FreeBSD::Services::RcConf::Server.from(FreeBSD::Sandbox::Processes::Conf.etc,
        variables: ["*_enable", "hostname"], files: ["/etc/rc.conf", "/etc/rc.conf.d/*"], write: true)
    }
  end
end
```

`spec/services/fixtures/rc_conf_graph.cr` is a working program. As a daemon on
a Unix socket use `Privsep::Daemon.run(Api, -> { Server.new(etc, ...).as(Api::Handler) }, socket: ..., allow_uids: [...])`
(one handler, so one `limit_*` state, per client).

`limit_variables` / `limit_files` follow the `Privsep::Allow` convention: a
limit only narrows, a name the configuration does not allow (or that is outside
an earlier limit) is `NotCapable`, and every operation checks the limit as well
as the configuration. In a graph process the handler is shared by its edges; in
a daemon each client has its own.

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
