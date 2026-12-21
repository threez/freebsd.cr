# cloud_init: security notes

Part of the library-wide [threat model and review](../../../THREAT.md), which has the threat model, the shared controls (`SafeFS`, `AtomicFile`, fail-closed defaults) and the index of all findings. Usage is in the [README](README.md).

## Summary

5 findings: 4 fixed, 1 accepted.

| ID | Severity | Status | Finding |
|---|---|---|---|
| PKG-1 | high | fixed | `CloudInit.rearm` follows symlinks inside a mounted (guest-controlled) root |
| PKG-2 | medium | fixed | `Seed#write_file` writes secrets through a predictable, follow-symlink temp file with default (world-readable) mode |
| CORE-8 | low | fixed | cloud-init seed/rearm: predictable temp name, symlink-following writes/deletes, secrets in seed |
| PKG-17 | low | fixed | Plaintext passwords and private host keys are placed in the seed ISO; not zeroized; no warning for `plain_text_passwd` |
| PKG-18 | info | accepted | Unvalidated values forwarded to nuageinit (sudo/doas rule bodies, user and file names) |

## Also affected

Findings recorded under another module that touch this one:

- CORE-2 (medium, fixed): `make_home` and `remove_home` follow symlinks inside an untrusted `root:` prefix (jail or mounted disk escape) (see [THREAT.md](../../../THREAT.md))
- CORE-9 (low, fixed): Users: password hashes/plain passwords handled as ordinary Strings, and accepted unvalidated (see [src/freebsd/users/THREAT.md](../users/THREAT.md))

## Controls already in place

- src/freebsd/cloud_init/crypt.cr:22,29 salts from `Random::Secure`, salt regex `\A...\z`, NUL in password rejected (crypt.cr:55), `crypt_r` (re-entrant) is used, a `*`-prefixed result is treated as failure.
- cloud_init/crypt.cr:16-21,42 `Crypt.sha512` validates salt (`[./0-9A-Za-z]{1,16}`), rounds (1000..999999999) and rejects a NUL in the password. crypt.cr:15,29 salt from `Random::Secure`. crypt.cr:44 `crypt_r` with a caller buffer (thread-safe). `CryptData` layout matches `struct crypt_data` (int + 256 bytes, lib_crypt.cr:7-10). crypt.cr:48 rejects `*0`/`*1` failure strings.
- cloud_init/yaml_support.cr:17,43 and user_data.cr:305 Documents are serialised through the std `YAML::Any` writer, so values are quoted by the emitter. No string concatenation builds YAML, so a newline or colon in a hostname/key/command cannot add keys.
- cloud_init/user_data.cr:85,287-298 `ChpasswdUser` forces `type: text` for non-hash passwords, and warnings flag a non-hash `passwd:` that would be stored verbatim. seed.cr:38-40 and :45 warn on bad user-data headers and unsupported network sections.
- cloud_init/seed.cr:55 Seed entry names are fixed literals (`meta-data`, `user-data`, ...). No user-controlled name reaches the ISO, so no path traversal in the seed.

## Findings

### PKG-1 `CloudInit.rearm` follows symlinks inside a mounted (guest-controlled) root
- Severity: high (when the clone is tenant or guest controlled, the intended use of the `root` argument); low if the root is trusted.
- Status: fixed
- Where: cloud_init/rearm.cr:35-38 (`etc/ssh`), :43-47 (`root`, `home/*` then `.ssh/authorized_keys`), :52-53 (`var/cache/nuageinit/*`), :58-59 (`etc/hostid*`), :63 (`File.write(root/firstboot)`), :72-75 (`File.delete`).
- Class: filesystem (symlink following, path resolution outside the intended root).
- Attacker / precondition: the contents of the cloned disk mounted at `root` are controlled by the guest or tenant. The caller is root on the host (needed to delete files). The README says rearm works on "the mount point of the clone".
- Impact: the guest can make the host delete or truncate host files. Intermediate path components are resolved by the host kernel, so an absolute symlink in the clone (`/etc` -> `/etc`, `/home/x` -> `/root`, `/var/cache/nuageinit` -> `/usr/local/bin`) points at the host's tree, not at the clone's. Examples:
  - `home/evil -> /root` makes rearm delete the host `/root/.ssh/authorized_keys`.
  - `etc/ssh -> /etc/ssh` (via an `etc` symlink) deletes the host's `ssh_host_*` keys.
  - `var/cache/nuageinit -> <any dir>` deletes every regular file in that host directory, until the first subdirectory makes `File.delete` raise.
  - A symlink `/firstboot -> /etc/master.passwd` makes `File.write(..., "")` (open O_WRONLY|O_CREAT|O_TRUNC, follows the link) truncate the host's `/etc/master.passwd`.
- Evidence: `File.join(root, ...)` is used for every path. Only existence and `File.directory?`/`File.symlink?` checks are made, and they are made on the path as a whole (rearm.cr:27,47,68). `File.delete` unlinks only the last component. All earlier components are resolved against the host. The ordering of the checks (`File.exists?` then `remove`) is also a TOCTOU, but a static symlink is enough.
- Fix: resolve the root once with `File.realpath` and walk each component with `openat(O_DIRECTORY|O_NOFOLLOW)` from an fd of the root (`unlinkat`/`openat(O_NOFOLLOW|O_CREAT|O_EXCL)` for the final file). Or run the operation in a child that is `chroot`ed or capability-sandboxed (Capsicum `cap_enter` with only the root directory fd). At minimum `lstat` every component and refuse symlinks. Write `firstboot` with `O_NOFOLLOW`.
- Control: `CloudInit.rearm` (src/freebsd/cloud_init/rearm.cr) never resolves a path through the kernel. Directories are opened with `SafeFS.walk` from a descriptor of the root (`Resolve::Beneath`: relative links that stay inside the root, such as the stock `/home -> usr/home`, work; absolute or escaping links raise `SafeFS::SymlinkError`), children are listed through that descriptor, entries are removed with `SafeFS.remove_tree` (`unlinkat`, symlinks unlinked and never followed) and `/firstboot` is written last with `SafeFS.write_file` (O_EXCL temp file, rename; a symlink at `firstboot` raises). A hostile tree makes rearm stop with an error and the host untouched.
- Test: spec/cloud_init/hardening_spec.cr "FreeBSD::CloudInit.rearm on a hostile root" (home/x -> outside, root -> outside, home/evil/.ssh -> outside, etc/ssh -> outside, etc -> outside, var/cache/nuageinit -> outside, firstboot -> outside file, symlinked authorized_keys, symlinked host key, NUL root, stock /home -> usr/home, cache subdirectories).
- Residual risk / behaviour change: rearm raises `FreeBSD::SafeFS::Error` (not only `ValidationError`) on a hostile or symlinked tree; entries handled before the failing one stay removed. A symlinked user home inside /home that points out of /home (even inside the root) is refused instead of followed. Concurrent modification of the clone by a running guest during rearm is not defended against (the clone must not be running).

### PKG-2 `Seed#write_file` writes secrets through a predictable, follow-symlink temp file with default (world-readable) mode
- Severity: medium
- Status: fixed
- Where: cloud_init/seed.cr:70-78 (also seed.cr:33-50 for what the image contains).
- Class: filesystem (predictable temp file, symlink following, secret in world-readable file, no fsync).
- Attacker / precondition: a local user who can create files in the seed's directory (a shared directory such as /tmp or /var/tmp, or any group-writable VM directory), or who can read it. The victim is a root caller.
- Impact:
  - Arbitrary file overwrite: the attacker pre-creates `<path>.tmp<pid>` as a symlink to a target. `File.open(temp, "w")` follows it and truncates the target. The pid range is small.
  - The seed holds crypt hashes, `plain_text_passwd`, `ssh_keys` host private keys and `runcmd`s. The file is created 0666 & ~umask (normally 0644), so other local users can read it.
  - A crash after the rename but before the data hits disk can leave an empty or partial seed (no `fsync`).
- Evidence: `temp = "#{path}.tmp#{Process.pid}"` (seed.cr:71). `File.open(temp, "w")` is O_WRONLY|O_CREAT|O_TRUNC with the default mode (no O_EXCL, no O_NOFOLLOW, no explicit permissions). `File.rename` follows (seed.cr:73-74). There is no `fsync` of the file or the directory.
- Fix: open the temp file with `O_CREAT|O_EXCL|O_NOFOLLOW|O_WRONLY` and mode 0600, with a random suffix. `fsync` the file, `rename`, then `fsync` the directory. Allow a mode parameter (the seed is meant to be attached to a VM, so 0600 or 0640 is enough).
- Control: `Seed#write_file(path, mtime:, mode: 0o600)` (cloud_init/seed.cr) builds the image in memory and calls `SafeFS.write_file(nil, path, ...)`: random-named temp file in the same directory created `O_EXCL|O_NOFOLLOW`, `fchmod` to *mode* (default 0600), fsync, rename, directory fsync. A symlink or non-regular file at *path* raises `SafeFS::SymlinkError`/`NotRegularError`.
- Test: spec/cloud_init/hardening_spec.cr "Seed#write_file hardening" (mode 0600 default and `mode:`, planted symlink at the target and at the old `path.tmp<pid>` name, no stray temp files).
- Residual risk / behaviour change: default file mode changes from 0644 to 0600 (pass `mode: 0o644`/`0o640` when a hypervisor running as another user reads the seed); an existing symlink at *path* is now an error instead of being replaced. The ISO content itself still carries secrets (PKG-17).

### CORE-8 cloud-init seed/rearm: predictable temp name, symlink-following writes/deletes, secrets in seed
- Severity: low
- Status: fixed
- Where: src/freebsd/cloud_init/seed.cr:70-77, src/freebsd/cloud_init/rearm.cr:33-73
- Class: filesystem
- Attacker / precondition: local writer in the output directory (seed); content of the image root (rearm).
- Impact: `write_file` uses `"#{path}.tmp#{Process.pid}"` with `File.open(temp,"w")` (no O_EXCL/O_NOFOLLOW, 0666&~umask): predictable name, symlink at that name is truncated/written as the caller; the seed contains user-data (password hashes, ssh keys, `chpasswd`) but is created world-readable under a default umask 022 (ISO files are also 0644, seed.cr:56). `rearm` (`File.exists? || File.symlink?` then `File.delete`, `File.write(root/firstboot)`) follows symlinked parent directories in an image root (see CORE-2) and deletes arbitrary host files if `etc/ssh` is a symlink to a host dir; `File.write(.../firstboot, "")` follows a symlink at `firstboot`.
- Evidence: the lines cited. No `mode:`/`perm:` on the temp.
- Fix: same as CORE-4 (use AtomicFile-style O_EXCL|O_NOFOLLOW|0600 open for the seed; document 0600), and for rearm lstat every component under `root` / use `openat` `O_RESOLVE_BENEATH` + `unlinkat`.
- Control: seed write via `SafeFS.write_file` (see PKG-2) and rearm via SafeFS walk/`remove_tree`/`write_file` (see PKG-1); no path is resolved by the kernel below the root, no predictable temp name, no follow-symlink open.
- Test: spec/cloud_init/hardening_spec.cr (rearm and seed groups).
- Residual risk / behaviour change: see PKG-1 and PKG-2.

### PKG-17 Plaintext passwords and private host keys are placed in the seed ISO; not zeroized; no warning for `plain_text_passwd`
- Severity: low
- Status: fixed
- Where: cloud_init/user_data.cr:34 (`plain_text_passwd`), :84-86 (`ChpasswdUser` with `type: text`), :233 (`ssh_keys` private keys), :50-53 (`password=` takes a plaintext String); cloud_init/crypt.cr:40-49 (password and the `CryptData` buffer stay in memory); cloud_init/seed.cr:54-58.
- Class: network/crypto (credential handling).
- Attacker / precondition: any reader of the seed file or of the CD-ROM the guest sees. The seed stays on the attached medium (readable by every process in the guest that can open `/dev/iso9660/cidata` or `/dev/cd0`).
- Impact: with `plain_text_passwd` or `type: text`, the clear-text password is stored in the ISO, readable in the guest for the life of the medium (nuageinit hashes it on the guest, but the ISO keeps the clear text). Private SSH host keys have the same exposure. `warnings` (user_data.cr:269-299) warns for verbatim storage of non-hash `passwd:` but not for `plain_text_passwd`/`type: text`. Strings holding the password and the crypt buffer (`CryptData.buf`) are not wiped. The seed file mode is covered by PKG-2.
- Evidence: the code above. README line 64-75 documents the hash approach but also the plaintext path.
- Fix: warn on `plain_text_passwd`, `type: text` and `ssh_keys`; prefer `Crypt.sha512`; document removing/detaching the seed after first boot. Optionally zero the `CryptData` after use.
- Control: cloud_init/user_data.cr `UserData#warnings` (and so the log in `to_yaml`) now warns about `plain_text_passwd`, chpasswd `type: text` passwords, and `ssh_keys` (private host keys in the seed); README section "Secrets in the seed" explains detaching the seed and preferring `Crypt.sha512`; the file mode is covered by PKG-2 (0600).
  Update (15.2.0): `Seed#to_slice` builds the image in a pre-sized `IO::Memory` (1 MiB, so a normal seed is not regrown and leaves no stale copy); `Seed#write_file` now zeroes the image buffer after writing (cloud_init/seed.cr). New `Seed#with_image { |bytes| }` yields the image and wipes it after the block (also when it raises); `Seed.wipe(bytes)` zeroes a slice (`explicit_bzero`) for callers of `to_slice`. `Crypt.crypt` zeroes the crypt(3) `CryptData` work buffer in an `ensure` (cloud_init/crypt.cr, lib_crypt.cr). The clear-text warnings and README section "Secrets in the seed" are kept and extended.
  Update (15.2.0): `UserData#to_yaml` (so `Seed#files`/`write_file`) calls `check_secrets!` (cloud_init/user_data.cr) and raises `CloudInit::PlaintextPasswordError` for `plain_text_passwd`, a `passwd:` that is not a crypt hash (lock markers `*`, `!`, `!!`, `*LOCKED*` allowed) and `chpasswd` passwords that are not a hash (`RANDOM` allowed). It raises `CloudInit::PrivateKeyError` for `ssh_keys` entries named `*_private`. Opt in with `allow_plaintext_passwords = true` / `allow_private_keys = true`; `Crypt.sha512`/`ChpasswdUser.hashed` remain the documented route; warnings still logged. README updated.
- Test: spec/cloud_init/hardening_spec.cr "warns about plain_text_passwd, type text and ssh_keys"; spec/cloud_init/cloud_init_spec.cr (hashed/typed chpasswd now yields exactly the clear-text warning).; update (15.2.0): spec/cloud_init/hardening_spec.cr "Seed wiping" group (with_image zeroes incl. on raise, Seed.wipe, no regrow, Crypt.sha512 still correct).; update (15.2.0): spec/cloud_init/hardening_spec.cr "refuses plain_text_passwd, a non-hash passwd and chpasswd text passwords", "accepts hashes, locked markers and RANDOM without opt-in", "refuses private host keys without allow_private_keys, accepts public ones"; existing specs in cloud_init_spec.cr/hardening_spec.cr set the opt-ins.
- Residual risk / behaviour change (15.2.0): BREAKING: serialising user-data with plain passwords (`ChpasswdUser.new("root","pw")`, `plain_text_passwd`, `User#passwd="plain"`) or private host keys now raises; set `allow_plaintext_passwords`/`allow_private_keys` on the UserData or hash the password. With the opt-in the clear text still sits in the ISO and is not zeroized. Raw String user-data is not inspected.
### PKG-18 Unvalidated values forwarded to nuageinit (sudo/doas rule bodies, user and file names)
- Severity: info
- Status: accepted
- Where: cloud_init/user_data.cr:23-72 (`User#sudo`, `doas`, `name`, `homedir`, `shell`), :125-152 (`WriteFile#path`, `permissions`, `owner`), :174-196 (`PowerState#condition`), :243-245 (`bootcmd`/`runcmd`).
- Class: injection into generated config (downstream, by design).
- Attacker / precondition: an untrusted value reaches these fields. YAML itself is safe (see controls), but nuageinit appends `sudo`/`doas` text to `sudoers.d/90-nuageinit-users`/`doas.conf` (/usr/share/flua/nuage.lua:492-580), and `runcmd`, `bootcmd` and `power_state.condition` are shell by definition.
- Impact: a newline in `sudo` adds sudoers lines; `write_files.path` is any path, and user-data content already runs as root at first boot. The binding performs no validation, so it is a caller-trust issue only.
- Fix: document that every field is trusted input; optionally reject newlines in `sudo`/`doas`/`name`/`homedir`/`shell`.
- Control: documentation: cloud_init/README.md states that all `UserData` fields (sudo/doas rules, write_files paths, user/file names, runcmd, bootcmd, power_state) are passed to nuageinit as given and run as root on first boot, so they are trusted input. No validation added.
- Test: n/a
- Residual risk / behaviour change: an untrusted value in these fields is root code execution in the guest; by design.
