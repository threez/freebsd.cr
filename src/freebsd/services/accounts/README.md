# FreeBSD::Services::Accounts

Users, groups, group members and `authorized_keys` below a jail root, as a
privsep service (the "Users" service of the jail-hosting roadmap). A root
process (no `cap_enter`: pwd_mkdb and chown need root) answers a small nvlist
API; the program that manages jails never gets root. It wraps
`FreeBSD::Users::Database` (libutil, as pw(8) does) and `FreeBSD::SafeFS`.
Passwords are never set: an account gets `*`, so only ssh keys log in.

```crystal
require "freebsd/services/accounts"

policy = FreeBSD::Services::Accounts::Policy.new(
  root_prefixes: ["/jails"],
  user_names: /app[0-9]*/, group_names: /app[0-9]*/,   # matched entirely
  uids: 2000..2999, gids: 2000..2999,                  # the ids the service owns
  homes: /\/home\/[a-z0-9]+/, shells: ["/bin/sh"], login_classes: ["default"],
  member_groups: ["www"],                              # groups outside the gid range users may join
  key_types: ["ssh-ed25519"], max_keys: 16, max_users: 64)
server = FreeBSD::Services::Accounts::Server.new(policy)
```

`Server.new` without a policy denies everything. Options `require_stopped`
(default true) and `remove_home` (default false) are described below.

## API

| Command | Arguments | Returns | What it does |
| --- | --- | --- | --- |
| `add_group` | `root`, `name`, `gid` | `Bool` | Adds the group; false when the same group exists, `Exists` for a clash |
| `delete_group` | `root`, `name` | `Bool` | Removes a group in the gid range; false when missing |
| `add_user` | `root`, `name`, `uid`, `gid`, `home`, `shell`, `login_class`, `groups`, `create_home` | `Bool` | Adds the user (primary group must exist); false when the same user exists |
| `delete_user` | `root`, `name`, `remove_home` | `Bool` | Removes a user in the uid range; `remove_home` only when the policy allows it |
| `add_member`, `remove_member` | `root`, `group`, `user` | `Bool` | Changes a group's member list |
| `set_authorized_keys` | `root`, `name`, `keys` | `Bool` | Replaces `~/.ssh/authorized_keys` (mode 0600, owned by the user) |
| `accounts` | `root` | `Array(Account)` | The accounts in the uid range |

Errors: `Denied(reason)`, `Invalid(reason)`, `LimitExceeded(limit)`, `Exists(what)`,
`Failed(operation)`.

## Checks on every request

- `root`: strictly below a prefix; it and every directory above it are real
  directories owned by root and not writable by group or others
  (`Services::TrustedRoot`).
- Names match the patterns entirely; ids must lie in the ranges (1..65532, never
  root, nobody or nogroup); the home matches `homes` and is at least two levels
  deep; shell and login class must be listed; a user joins only groups in the gid
  range or in `member_groups`.
- Accounts outside the ranges (root, daemon, ...) cannot be listed, changed or
  removed, and cannot be given new members.
- Keys: one public key per element, `type base64 [comment]`, a listed type, no
  options (`command=`, `from=`, ...), at most `max_keys` and 16 KiB.
- The files libutil edits: `etc` must be a real directory and none of
  `master.passwd`, `passwd`, `group`, `pwd.db`, `spwd.db` (and the two `.tmp`
  names) may be a link or not a regular file.
- With `require_stopped` the files are only edited when no jail (also none that is
  stopping) has the root as its path. Keys are written through `SafeFS` descriptors
  and are safe while a jail runs.
