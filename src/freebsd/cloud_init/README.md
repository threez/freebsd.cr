# FreeBSD::CloudInit

Input for FreeBSD's `nuageinit` (the cloud-init subset in the base system,
`/usr/libexec/nuageinit`): the NoCloud seed ISO, typed user-data, meta-data
and network config, SHA-512 password hashes, and re-arming a cloned disk.
No `makefs`, `openssl passwd`, temporary directory or string interpolation.

```crystal
require "freebsd/cloud_init"
```

```crystal
include FreeBSD::CloudInit

data = UserData.new
data.hostname = "vm0"
data.packages << "tmux"
admin = User.new("admin", groups: ["wheel"], sudo: "ALL=(ALL) NOPASSWD:ALL")
admin.ssh_authorized_keys << "ssh-ed25519 AAAA... me"
data.users << "default" << admin

net = NetworkConfig.new
net.ethernet("vtnet0", addresses: ["192.0.2.10/24"], gateway4: "192.0.2.1")

seed = Seed.new(MetaData.new("iid-vm0", local_hostname: "vm0"), data, net)
File.open("seed.iso", "w") { |file| seed.write(file) }   # or seed.write_file / seed.to_slice
```

The ISO has the volume id `cidata` and the lower-case files `meta-data`,
`user-data` and `network-config` (Rock Ridge keeps the names; plain ISO 9660
would upper-case them and nuageinit reads lower-case names). Attach it as a
CD-ROM on the first boot. nuageinit finds it as `/dev/iso9660/cidata`
(matched case-insensitively; the label is stored upper-case), mounts it and
runs.

## Typed documents

`UserData` has the keys nuageinit reads (15.2): `hostname`, `fqdn`,
`manage_etc_hosts`, `timezone`, `locale`, `keyboard`, `groups`, `users`
(`User` or `"default"`), `ssh_authorized_keys`, `ssh_keys`, `ssh_deletekeys`,
`ssh_pwauth`, `disable_root(_opts)`, `allow_public_ssh_keys`, `chpasswd`,
`network`, `mounts`, `ntp`, `ca_certs`, `write_files`, `bootcmd`, `runcmd`,
`package_update`, `package_upgrade`, `packages`, `final_message`,
`power_state`. Other keys (`resolv_conf`, `phone_home`, ...) go in `#extra`.
Nothing set means nothing written; strings YAML would read as other types
(`"true"`, `"123"`) are quoted by the std YAML writer.

`#warnings` (also logged under `freebsd.cloud_init` when serialising) names
what nuageinit ignores or does differently:

- unknown user-data keys, `hostname` together with `fqdn`;
- a `passwd` that is not a crypt hash (stored verbatim);
- `chpasswd` entries without a hash and without `type: text`;
- network entries it skips: only v2 `ethernets` are read (v1 documents,
  bonds, bridges, vlans, `dhcp6`, `routes`), `dhcp4` wins over `addresses`,
  gateways and nameservers need static `addresses`, `set-name` needs
  `match.macaddress`;
- `UserData.unsupported_keys(yaml)` and `NetworkConfig.unsupported_sections(yaml)`
  check hand-written documents.

`MetaData` writes `instance-id`, `local-hostname`/`hostname`, `public_keys`
(the key name nuageinit reads, not cloud-init's `public-keys`) and `uuid`.

## Passwords

```crystal
FreeBSD::Crypt.sha512("secret")                 # "$6$<random 16 chars>$..."
FreeBSD::Crypt.sha512("secret", "mysalt", rounds: 100_000)
user.password = "secret"                        # sets User#passwd to a SHA-512 hash
ChpasswdUser.hashed("root", "secret")
```

`crypt_r(3)` of libcrypt, thread safe; replaces `openssl passwd -6`.
nuageinit's `passwd:` and `chpasswd` password fields take a **hash** unless
the entry says `type: text` (`ChpasswdUser.new` sets it for anything that does
not look like a hash). A plain text left in `passwd:` is stored verbatim and
can never log in. Older nuageinit releases without `chpasswd.users[].type`
only accept hashes: use `Crypt.sha512` there. `plain_text_passwd` is hashed by
the system (`pw usermod -h 0`).

**Clear-text passwords are refused by default.** `UserData#to_yaml` (and so
`Seed#files`/`write_file`) raises `CloudInit::PlaintextPasswordError` for
`plain_text_passwd`, a `passwd:` that is no crypt hash (`*`/`!` lock markers
are fine), and `chpasswd` passwords that are no hash (`RANDOM` is fine). Use
`Crypt.sha512`/`ChpasswdUser.hashed`, or set
`user_data.allow_plaintext_passwords = true` to store them anyway. Private
SSH host keys (`ssh_keys["ed25519_private"]`, ...) raise `PrivateKeyError`
unless `user_data.allow_private_keys = true`.

## Re-arming a clone

```crystal
FreeBSD::CloudInit.rearm("/mnt/clone")   # a mounted root; "/" for the running system
```

nuageinit (rc keyword `firstboot`) runs only when `/firstboot` exists, so
`rearm` creates it, removes `/etc/ssh/ssh_host_*` (new host keys),
`authorized_keys` of root and `/home/*`, and `/var/cache/nuageinit/*`;
`hostid: true` also drops `/etc/hostid`. It works on a mounted root, no ssh.

The root may be a clone that the guest controls, so `rearm` never follows a
symlink out of it: every path is walked below the root with `openat(2)`
(`FreeBSD::SafeFS`), removed with `unlinkat(2)` and `/firstboot` written
through a fresh file. Relative links that stay inside the root (the stock
`/home -> usr/home`) work; a link that points elsewhere (`home/x -> /root`,
`etc/ssh -> /etc/ssh`, `/firstboot -> /etc/master.passwd`) raises
`FreeBSD::SafeFS::SymlinkError` and rearm stops with the host untouched
(`/firstboot` is written last, so a failed rearm does not arm the clone).

## Secrets in the seed

The seed carries what you give the user-data: password hashes, SSH keys,
`runcmd`s, and with `plain_text_passwd`, `chpasswd` `type: text` or `ssh_keys`
clear-text passwords and private host keys (refused unless
`allow_plaintext_passwords` / `allow_private_keys` are set; `UserData#warnings`
and the log say so). Everything in the guest that can read the CD-ROM can read them.
`Seed#write_file(path, mode: 0o600)` therefore creates the file mode 0600
(random temp name, `O_EXCL`, fsync, rename; a symlink at *path* raises);
pass `mode:` when a hypervisor running as another user must read it. Prefer
`Crypt.sha512` hashes and detach the seed after the first boot.

In memory the image is a `Bytes` buffer. `Seed#write_file` zeroes it after
writing; for `Seed#to_slice` use `seed.with_image { |image| ... }` (zeroes the
buffer after the block, also on error) or call `Seed.wipe(image)` yourself.
`Crypt.crypt` zeroes the crypt(3) work buffer. Crystal `String`s (the
password you pass in, the YAML text, libarchive's own temporary file) cannot
be wiped and stay until the GC reuses them.

All fields of `UserData` (`sudo`/`doas` rules, `write_files.path`, user and
file names, `runcmd`, `bootcmd`, `power_state.condition`) are passed to
nuageinit as given and run as root on first boot: treat them as trusted
input and never fill them from untrusted data.

## Gotchas

- A new `instance-id` alone does **not** start a second first boot; only
  `/firstboot` does.
- `bootcmd` runs after rc.conf was read: settings that depend on rc.conf
  belong in `/etc/rc.conf.d`.
- Files in the ISO are stored read-only (0o444, whatever the mode given) and
  the image is a plain disk: keep secrets out of it where possible (hashes
  instead of passwords).
- The root spec (`spec/cloud_init/cloud_init_root_spec.cr`) mounts the image
  with mdconfig(8); the other specs need no privileges.

## Security

Threats considered, the controls in place and the review findings for this module: [THREAT.md](THREAT.md).
