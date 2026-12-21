# FreeBSD::Users

Users, groups and login classes without `pw(8)`: read and edit
`master.passwd` and `group` on the host or under a root prefix (a jail, a
mounted disk, a staging directory), set password hashes, and query
`login.conf(5)` classes with typed accessors.

```crystal
require "freebsd/users"
```

> **Platform:** FreeBSD. On other platforms the shard compiles and the
> calls raise `FreeBSD::Users::UnsupportedPlatformError`. Reading and
> editing a root prefix needs no root when you own the files; the host's
> `/etc` needs root.

## Reading

```crystal
db = FreeBSD::Users::Database.new("/jails/web")   # default "/"
db.users                         # Array(User), from <root>/etc/master.passwd
db.user?("www")                  # by name or by uid, nil when missing
db.group("wheel").members        # => ["root"]
db.groups_of("root")             # primary group first, then memberships
db.next_uid                      # lowest free uid in 1001..32000
```

Files are parsed directly: no NSS, only the local files of that root. A
non-root caller on the host falls back to `/etc/passwd` (no hashes, no
class). `FreeBSD::Users::Parser.master(text)` / `.passwd` / `.group` parse
any string.

## Editing

```crystal
db.add_user("alice", shell: "/bin/sh", gecos: "Alice", groups: ["wheel"],
  password: FreeBSD::Crypt.sha512("s3cret"), create_home: true)
db.update_user("alice", new_name: "alicia", shell: "/bin/csh")
db.change_password("alicia", "new")          # SHA-512 crypt
db.lock_user("alicia"); db.unlock_user("alicia")
db.delete_user("alicia", remove_home: true)

db.add_group("ops", gid: 2000, members: ["alicia"])
db.add_member("ops", "bob")                  # false when already a member
db.remove_member("ops", "bob")
db.update_group("ops", new_name: "operations")
db.delete_group("operations")
```

Safety rules of the editing calls:

- Names made only of dots (`.`, `..`) and homes that are not plain absolute
  paths (`..`, `.`, empty components, trailing slash) raise `InvalidError`.
- `password:` must be `*`, a `*LOCKED*...` form or a crypt(3) hash; `""`
  (login without password) needs `allow_empty_password: true`
  (`set_password(..., allow_empty: true)`). `change_password` uses
  100000 SHA-512 rounds by default. The plain text stays an ordinary
  String in memory (it cannot be wiped).
- uid 0 / gid 0 needs `allow_zero_id: true`.
- `create_home` / `remove_home` work below `root` with descriptors: a
  relative symlink that stays inside the root (`home -> usr/home`) is
  followed, anything that leaves it or is absolute is refused
  (`Database.new(root, SafeFS::Resolve::NoFollow)` refuses all symlinks).
  The home is created owned by the user, the skeleton is copied without
  following symlinks (regular files and directories only, no setuid bits),
  and `remove_home` deletes only a home two levels deep or more, unlinks a
  symlinked home instead of following it, and does not cross file systems.
  It is checked before the account is touched. A failed `add_user`
  removes the user, memberships and private group again.
- `User#inspect` / `to_s` hide the password hash.

`add_user` without `gid` creates a private group named like the user
(same number when free). Renaming a user updates the member lists;
deleting one removes it from every group and deletes its private group
when nobody else uses it. Each file edit is atomic and goes through
libutil, as in `pw(8)` and `vipw(8)`:

- users: `pw_init(<root>/etc)`, an exclusive flock of `master.passwd`,
  `pw_tmp`, `pw_copy` (replace / append / remove one record), `pw_mkdb`
  (runs `pwd_mkdb(8)`: `passwd`, `pwd.db`, `spwd.db`);
- groups: `gr_tmp`, `gr_copy`, `gr_mkdb`.

Records are rebuilt with `pw_scan` / `gr_scan`, so libutil validates every
line. The file is re-read under the lock for every change. Changes that
touch several files (a new user plus its group, a rename plus member
lists) are several edits, not one transaction; a failed `add_user` removes
the group it created.

## Login classes

```crystal
lc = FreeBSD::Users::LoginClass.get("staff")   # "default" when unknown
lc.name                    # class actually found
lc.str("path")             # String?
lc.num("priority")         # Int64?
lc.size("memorylocked")    # bytes, Int64?
lc.time("idletime")        # seconds, Int64?
lc.bool("ignoretime")      # Bool
# "unlimited" / "infinity" => LoginClass::INFINITY (RLIM_INFINITY)

FreeBSD::Users::LoginClass.for(user)           # class of a User (root class for uid 0)
FreeBSD::Users::LoginClass.current             # getloginclass(2)
FreeBSD::Users::LoginClass.current = "staff"   # setloginclass(2), root only
lc.setup(user, user.uid, LoginClass::Context::Umask | LoginClass::Context::Resources)
```

`setup` is `setusercontext(3)`: it changes the calling process (limits,
umask, groups, with `Context::User` also the uid), so call it in a forked
child that is about to exec the user's shell.

## Errors

All derive from `FreeBSD::Users::Error` (with `op` and `errno`):
`NotFoundError`, `ExistsError`, `PermissionError`, `LockedError`,
`InvalidError` (bad name or field, malformed file), `DatabaseError`
(`pwd_mkdb` failed), `SystemError`.

## Quirks

- libutil's `pw_lock` / `gr_lock` call `errx(3)` and **exit the process**
  with "the password db file is busy" when the file is locked. The lock is
  therefore taken in Crystal with a non-blocking `flock(2)` on the file
  itself (the same lock), so contention raises `LockedError` instead.
- `login_cap(3)` reads the host's `/etc/login.conf` only; there is no root
  prefix, and unknown classes silently resolve to `default` (check
  `lc.name`).
- A non-root `pw -R <root> usershow` shows class and expire as `0`; the
  files are right, that is the unprivileged `pwd.db` view.
- `pw_copy` replaces and appends records; every change rebuilds the whole
  database (`pw_mkdb(NULL)`), so renames and uid changes cannot leave a
  stale `pwd.db`.

## Security

Threats considered, the controls in place and the review findings for this module: [THREAT.md](THREAT.md).
