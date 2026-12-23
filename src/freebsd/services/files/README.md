# FreeBSD::Services::Files

Installs bytes a less trusted process rendered (nginx, pf, sshd, resolv.conf)
at allow-listed paths below a jail root, as a privsep service. A root process
(no `cap_enter`: it writes files owned by other users) answers a small nvlist
API; the program that manages jails renders the templates and never needs write
access to a jail's file system. It wraps `FreeBSD::SafeFS`. Nothing is rendered,
executed or read from a template here.

```crystal
require "freebsd/services/files"

nginx = FreeBSD::Services::Files::Rule.new(
  path: /etc\/nginx\/[a-z0-9._-]+\.conf/,  # relative to the jail root, matched entirely
  modes: [0o644], owners: [{0, 0}],        # what an installed file may have
  max_size: 65536, create_parents: true)   # bytes; make missing directories (root, 0755)
policy = FreeBSD::Services::Files::Policy.new(root_prefixes: ["/jails"], rules: [nginx])
server = FreeBSD::Services::Files::Server.new(policy)
```

`Server.new` without a policy denies everything.

## API

| Command | Arguments | Returns | What it does |
| --- | --- | --- | --- |
| `install` | `root`, `path`, `content`, `mode`, `uid`, `gid` | `Bool` | Writes `content` to `path` below `root` (a temporary file, then a rename). True when the file changed, false when it already had exactly this content, mode and owner |
| `remove` | `root`, `path` | `Bool` | Removes the regular file; false when missing. Directories and symlinks are never removed |
| `digest` | `root`, `path` | `String?` | SHA-256 of the regular file as hex, nil when missing |

Errors: `Denied(reason)` (`unconfigured`, `path`, `mode`, `owner`, `untrusted path`,
`not a regular file`, ...), `Invalid(reason)` (`root`, `path`, `mode`),
`LimitExceeded("size")`, `Failed(operation)`.

## Checks on every request

- `root`: a clean absolute path strictly below a `root_prefixes` entry; it and
  every directory above it must be reached through real directories only, owned
  by root and not writable by group or others (so nothing the jail controls is
  above the jail root).
- `path`: relative, plain components (`A-Za-z0-9._+@=,:-`), no `..`.
- The first rule whose `path` matches the whole path decides: `mode` must be in
  `modes` and carry no setuid, setgid or sticky bit, `uid:gid` must be in
  `owners`, the content at most `max_size` bytes (at most 1 MiB).
- Below the root nothing is followed: a symlink in the way (a directory or the
  file itself) is `Denied`, a file that is not regular is `Denied`.
