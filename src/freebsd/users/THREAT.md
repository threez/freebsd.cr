# users: security notes

Part of the library-wide [threat model and review](../../../THREAT.md), which has the threat model, the shared controls (`SafeFS`, `AtomicFile`, fail-closed defaults) and the index of all findings. Usage is in the [README](README.md).

## Summary

4 findings: 3 fixed, 1 partly-fixed.

| ID | Severity | Status | Finding |
|---|---|---|---|
| CORE-1 | medium | fixed | `delete_user(remove_home: true)` can recursively delete outside the home (".." and non-canonical homes, name ".." valid) |
| CORE-3 | low | fixed | skel copy follows symlinks and copies file content; ownership applied after a non-atomic copy |
| CORE-9 | low | fixed | Users: password hashes/plain passwords handled as ordinary Strings, and accepted unvalidated |
| CORE-10 | low | partly-fixed | Users: libutil fd and error handling details |

## Also affected

Findings recorded under another module that touch this one:

- CORE-2 (medium, fixed): `make_home` and `remove_home` follow symlinks inside an untrusted `root:` prefix (jail or mounted disk escape) (see [THREAT.md](../../../THREAT.md))

## Controls already in place

- src/freebsd/users/records.cr:88 `validate_name!` anchors with `\A...\z`, max 32 chars, first char not `-`.
- src/freebsd/users/records.cr:94 `validate_field!` rejects `:`, newline, NUL in password/class/gecos/home/shell (called from `User#to_line`, records.cr:22, and `Group#to_line`, records.cr:63) so master.passwd/group line injection is blocked on every write path.
- src/freebsd/users/records.cr:60-66 group members are validated as names before being joined with `,`.
- src/freebsd/users/database.cr:340 `id!` bounds uid/gid to 0...UInt32::MAX; parser.cr:55 rejects id 0xFFFFFFFF and non-numeric ids.
- src/freebsd/users/database.cr:381-403, 413-436 all edits go through libutil (`pw_tmp`/`pw_copy`/`pw_mkdb`, `gr_*`), so file modes, the temp file, and the pwd_mkdb run (absolute path inside libutil) are libutil's, not hand-rolled. Records are rebuilt as text and parsed by libutil `pw_scan`/`gr_scan` (lib_users.cr:2-4, database.cr:464-474), so no `struct passwd` layout is mirrored.
- src/freebsd/users/database.cr:446-456 non-blocking `flock` on master.passwd/group (`LOCK_EX|LOCK_NB`), no libutil `errx`; Crystal opens with O_CLOEXEC; failure maps to `LockedError`/`PermissionError`. Writes fail closed for non-root (master.passwd is 0600 so `File.new(path,"r")` raises EACCES -> `PermissionError`).
- src/freebsd/users/database.cr:379,411 process-wide Mutex around libutil global state.
- src/freebsd/users/database.cr:393/394,425/426 `ensure` frees the scanned records (`LibC.free`), closes the lock fd and calls `pw_fini`/`gr_fini`.
- src/freebsd/users/database.cr:367,369 home ownership uses `follow_symlinks: false` (lchown).
- src/freebsd/users/database.cr:373-375 `remove_home` refuses the literal homes "/", "/nonexistent", "".
- src/freebsd/users/database.cr:70-74 `users` falls back to passwd(5) only on EACCES; the hash is never copied into the fallback, parse errors print only the name field (parser.cr:62).
- src/freebsd/users/login_class.cr:157-158 `getloginclass` into a fixed 256 byte buffer with the size passed; login_cap strings go through `String.new(ptr)` after a null check (login_class.cr:98-99).

## Findings

### CORE-1 `delete_user(remove_home: true)` can recursively delete outside the home (".." and non-canonical homes, name ".." valid)
- Severity: medium
- Status: fixed
- Where: src/freebsd/users/database.cr:373-376 (`remove_home`), 188-190 (call), records.cr:88-92 (`validate_name!`), database.cr:134-135 (default home `/home/<name>`), no home validation in `add_user`/`update_user` (database.cr:131-133, 168).
- Class: path traversal / destructive filesystem operation
- Attacker / precondition: whoever controls the `home` field that ends up in master.passwd (an `add_user`/`update_user` argument fed from untrusted data, or master.passwd of a jail/disk image under `root:` edited by the jail's root, e.g. `home` = `/../../..` or `//`), or a user name `..`; a privileged caller then runs `delete_user(..., remove_home: true)`.
- Impact: `FileUtils.rm_rf` of an arbitrary directory tree as root, e.g. the whole host filesystem.
- Evidence: the guard is an exact string compare against "/", "/nonexistent", "" only. `validate_name!` regex `\A[A-Za-z0-9._][A-Za-z0-9._-]*\$?\z` accepts "." and "..", so `add_user("..")` is accepted and its default home is `/home/..`; `File.join(@root, "/home/..")` is `/home/..`, which `Dir.exists?` is true for, so `FileUtils.rm_r` (stdlib file_utils.cr:415-425: recurse into every child when `Dir.exists? && !symlink?`) walks `/home/..` = `/`. The same holds for homes like `//`, `/.`, `/usr/..`, or with `root:` set `/../..` (`File.join("/jails/web","/../..")`). The stdlib does not resolve or confine the path. Verified by reading `rm_r`; not executed.
- Fix: in `Users.validate_name!` reject names consisting only of dots (and ".", ".."); add `validate_home!` for add/update (absolute, no `..`/empty/`.` components, no repeated slashes) and in `remove_home` compute `File.expand_path(File.join(root, home))`, require it to be strictly below `File.expand_path(root)` and not equal to `<root>`, `<root>/home`, `<root>/usr`, etc. (refuse depth < 2), refuse if any component is a symlink (`lstat` each, or open with `O_NOFOLLOW`/`O_RESOLVE_BENEATH` and `unlinkat`).
- Control: `Users.validate_name!` refuses names made only of dots (records.cr). New `Users.validate_home!` (records.cr) requires an absolute path without `..`, `.`, empty components or trailing slash; it runs in `add_user`/`update_user` and again in `remove_home` (the field may come from a hostile master.passwd). `remove_home` (database.cr `check_removable!`/`remove_home`) refuses `/`, `/nonexistent`, empty and any home shallower than two components, and deletes with `SafeFS.remove_tree(root, home)` (descriptor walk, no symlink following, does not cross file systems, `..` impossible). `delete_user(remove_home: true)` runs the check before changing master.passwd, so a bad home fails the call with no change.
- Test: spec/users/users_security_spec.cr "refuses user and group names made only of dots", "refuses homes that are not plain absolute paths", "does not delete anything outside the root for a hostile home in master.passwd", "removes a normal home tree"
- Residual risk / behaviour change: homes that are not plain absolute paths (relative, with `..`, `//`, trailing slash) are now rejected by add_user/update_user with InvalidError. A home on its own mount below the home directory makes remove_home raise (SystemError) instead of crossing the mount. delete_user raises InvalidError for existing users with such a home when remove_home: true (even though the account could previously be deleted).

### CORE-3 skel copy follows symlinks and copies file content; ownership applied after a non-atomic copy
- Severity: low
- Status: fixed
- Where: src/freebsd/users/database.cr:358-370
- Class: symlink following / info disclosure
- Attacker / precondition: `<root>/usr/share/skel` is under attacker influence (jail root, image) or contains a symlink (e.g. `dot.profile -> /etc/master.passwd`); `create_home: true` run as root.
- Impact: the target file's content is copied into the new user's home and then chowned to that user (readable secret leak, e.g. master.passwd hashes). Entries that already exist are skipped by `File.exists?(target)` (follows symlinks; a dangling symlink in home does not count as existing, but the home is brand new).
- Evidence: `FileUtils.cp_r` on a non-directory calls `File.copy`, which opens the source following symlinks; `Dir.each_child(skel)` entries are not lstat-checked. The directory is created 0755 under the caller's umask (`Dir.mkdir_p(path, 0o755)` is masked by umask; with umask 077 the home is 0700 and with a looser umask never wider than 0755, so no leak there).
- Fix: `File.info?(src, follow_symlinks: false)`; copy regular files and directories only, recreate symlinks with `File.symlink(File.readlink(src))` (or skip), open source with O_NOFOLLOW; chown each created entry immediately after creating it (fchown on the fd).
- Control: users/skel.cr `SkelCopy` copies `<root>/usr/share/skel` via descriptors: only regular files and directories (symlinks, devices, FIFOs skipped), sources opened `O_NOFOLLOW|O_NONBLOCK`, targets `O_EXCL|O_NOFOLLOW` created 0600 then `fchown` to the user before data is written and `fchmod` to the source mode with setuid/setgid/sticky stripped; existing entries are left alone; nesting limit 16; `dot.` to `.` only on top-level names as before. The old `**/*` chown pass is gone (each entry is owned at creation).
- Test: users_security_spec.cr "does not copy through symlinks and strips special mode bits"
- Residual risk / behaviour change: symlinks in the skeleton are no longer recreated (skipped).

### CORE-9 Users: password hashes/plain passwords handled as ordinary Strings, and accepted unvalidated
- Severity: low
- Status: fixed
- Where: src/freebsd/users/database.cr:229-231 (`set_password`), 234-236 (`change_password`), records.cr:6-17 (`User` record), users/README.md; src/freebsd/cloud_init/crypt.cr:19,44-51
- Class: credential handling
- Attacker / precondition: log/inspect output, core dumps, callers passing malformed hashes.
- Impact: (a) `record User` auto-generates `inspect`/`to_s` that include the `password` hash, so `p user` or logging an exception holding a `User` leaks hashes (error messages elsewhere are careful, parser.cr:62). (b) `set_password`/`update_user(password:)` accept any string without checking it is a crypt hash or one of `*`, `*LOCKED*...`, so `""` (login without password, flagged by `passwordless?`) or a plaintext string is written silently; `lock_user` can stack the prefix. (c) the plaintext and the `Crypt::CryptData` stack buffer are never zeroized (crypt.cr:44-46); default SHA-512 rounds are crypt(3)'s 5000 (database.cr:235 passes `rounds: nil`). (d) `add_user(uid: 0)`/`gid: 0` is accepted (`id!` allows 0), creating a second uid-0 account with no warning.
- Evidence: cited lines.
- Fix: override `User#inspect` to redact `password`; validate `password` against `^(\*|\*LOCKED\*)?(\$\d\w?\$[^:\s]+)?$` unless `allow_empty: true`; pass a higher default `rounds` (>= 100_000) or document; wipe buffers (`data.to_unsafe.clear`/`Slice#fill(0)`) after use; require an explicit flag for uid/gid 0.
- Control: `User#inspect`/`to_s` redact the password (records.cr). `Users.validate_password!` accepts only `*`, `*LOCKED*` forms and crypt hashes `$id$...`; empty needs `allow_empty_password: true` / `set_password(allow_empty: true)`; applied in add_user, update_user, set_password. `change_password` default is 100000 SHA-512 rounds (`Database::DEFAULT_ROUNDS`, was crypt's 5000). `add_user`/`update_user` refuse uid 0 / gid 0 (that newly appear) unless `allow_zero_id: true` (checked after the in-use checks, so existing ExistsError behaviour is kept).
- Test: users_security_spec.cr "refuses a password that is not a hash...", "hashes with 100000 rounds by default", "does not show the hash in inspect or to_s", "refuses uid 0 or gid 0 unless asked"
- Residual risk / behaviour change: Zeroization accepted. the plaintext password and crypt's CryptData buffer are not wiped (a Crystal String cannot be; cloud_init/crypt.cr is outside my area). Callers passing legacy DES hashes (13 chars) or plain text now get InvalidError; `password: ""` now needs the flag; `add_user(uid: 0)` needs `allow_zero_id`.

### CORE-10 Users: libutil fd and error handling details
- Severity: low
- Status: partly-fixed
- Where: src/freebsd/users/database.cr:386-393, 418-425, 452-456
- Class: resource leak / ordering (could not verify libutil internals: /usr/src is not present on this host)
- Attacker / precondition: callers triggering the validation errors (`InvalidError` from `scan_pw`/`scan_gr`).
- Impact: `pw_tmp(-1)` opens a temp file (line 387) and its fd is only consumed by `pw_copy`; if `scan_pw` raises (line 389-390) or the block raised after nothing, the tmp fd is not closed explicitly (`pw_fini` is expected to remove the temp name; the fd closing was not verified). Repeated failures in a long-running daemon could leak fds. The lock is on the master.passwd inode, which `pwd_mkdb` replaces by rename, so a waiter that opened the old inode can acquire a lock on the unlinked file (same limitation as vipw; the second process then edits a stale copy: `File.read(master_path)` under that lock reads the new path, but lock exclusion no longer holds). `add_user` composes several separately-locked steps (`add_group`, `edit_master`, `add_member`, `make_home`, database.cr:130-165) so a failure after `add_group` is repaired only for the private group, not for `add_member` failures (user left without some group memberships).
- Evidence: cited lines; libutil behavior is from memory, not verified.
- Fix: call `LibC.close(tmp)` in the `ensure` when `pw_copy` was not reached; lock a stable file (a dedicated lock path) or re-stat after `flock` to confirm the inode is still the current one; make `add_user` rollback complete.
- Control: in `edit_master`/`edit_group` the records are scanned (validated) before `pw_tmp`/`gr_tmp`, so the temp descriptor is opened only when pw_copy/gr_copy runs immediately after (no fd left when scanning raises). `lock_file` re-stats after `flock` and raises `LockedError` when master.passwd/group was replaced (inode/device changed) while waiting for the lock. `add_user` now rolls back on failure of add_member/make_home (user, memberships, private group, created home).
  Update (15.2.0): `make_home` removes the home directory it just created (`SafeFS.remove_tree`) when the owner check or the skeleton copy fails afterwards, so a failed `add_user(create_home: true)` leaves no half-filled home; a home that existed before is never touched (make_home returns early for it, the removal is only reached after this call made the directory). `add_user` then deletes the account, memberships and the private group it created (`delete_user`), so a failed call leaves nothing. `update_user` now puts the old name back (and the group member names already renamed) if renaming the member lists fails. (src/freebsd/users/database.cr)
- Test: users_security_spec.cr "does not leave a temporary file behind when libutil rejects a record", "does not create a home through a symlinked parent directory" (asserts the account is rolled back). The post-flock inode check is not unit tested (needs a concurrent pwd_mkdb).; update (15.2.0): spec/users/users_security_spec.cr "rollback of a failed add_user (CORE-10)": "removes the home, the account and the private group when the skeleton cannot be copied" (skeleton nested deeper than MAX_DEPTH), "leaves a clean home when the skeleton has unreadable files and symlink loops", "never removes a home that existed before".
- Residual risk / behaviour change (15.2.0): Unreadable skeleton files and symlink loops do not fail the copy (SkelCopy skips what it cannot open or that is a symlink), so they show a clean home rather than a rollback; the failing hostile skeleton is nesting beyond MAX_DEPTH or an I/O error. Parent directories created for the home (e.g. /home) are kept. Multi-file operations remain several separate edits, not a transaction: rollback is best-effort (a failure inside the rollback is swallowed and the original error raised); `delete_user` still removes the account before memberships/group/home, so a crash in between leaves stale memberships; the libutil fd question and the rename-race on the lock are unchanged. Tiny race: a home created by another process between the lstat check and mkdir would be removed on a later failure.
