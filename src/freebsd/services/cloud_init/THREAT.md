# services/cloud_init: security notes

Part of the library-wide [threat model](../../../../THREAT.md) (shared controls: `SafeFS`, fail-closed defaults). Usage is in the [README](README.md); the in-process code it wraps is [cloud_init](../../cloud_init/THREAT.md).

## Summary

7 notes: 6 controlled, 1 residual (accepted).

| ID | Severity | Status | Note |
|---|---|---|---|
| SCI-1 | high | controlled | A compromised client (or a hostile clone) must not make `rearm` touch the host |
| SCI-2 | medium | controlled | Secrets policy (clear-text passwords, private host keys) must not be the client's choice |
| SCI-3 | medium | controlled | The ISO writer cannot be libarchive in capability mode; own writer must not produce images the guest misreads |
| SCI-4 | low | controlled | Untrusted YAML (`extra`) parsed inside the service |
| SCI-5 | low | controlled | Resource use: image size, list lengths, descriptors |
| SCI-6 | low | controlled | The returned image holds secrets |
| SCI-7 | low | accepted | Content is trusted by design: it runs as root in the guest |

## Threat

Clients: the program that provisions guests (it can be compromised: it parses
tenant requests). Inputs it controls: the seed documents and a directory
descriptor of a mounted clone. The clone's contents are controlled by the
guest (a tenant). The service must give a compromised client no more than
"build a seed with these documents" and "rearm this directory".

## Controls

- **Capability mode.** The process is in Capsicum capability mode: no path
  can be opened, no program run, no socket made. `build_seed` needs only
  memory; `rearm` only the descriptor it is given.
- **Descriptor-rooted file work.** `rearm` calls `CloudInit.rearm_at(fd)`,
  built on `SafeFS` (`walk`, `remove_tree_at`, `write_file_at`, `list_at`):
  one component at a time with `openat(2)`, `Resolve::Beneath`, never
  following the last component, `unlinkat` for removal, `O_EXCL` temp file and
  `rename` for `/firstboot` (written last). The kernel adds its own limit in
  capability mode (every lookup is beneath the descriptor).
- **Rights.** The server limits its copy of the root descriptor to
  `REARM_RIGHTS`. No `mkdirat`, `symlinkat`, `linkat`, `fexecve`, `mmap`,
  `ftruncate`, `futimes`, `fchflags`, `fchown`, `fcntl`. Rights were found by
  removing each one in turn; a spec shows `mkdirat` fails on a descriptor so limited.
- **Allow-lists in the handler.** Nothing is on by default (`allow_seed`,
  `allow_rearm`, `allow_hostid`). A denied command raises `Api::Denied` and
  changes nothing (`spec/services_cloud/cloud_init_service_spec.cr`).
- **Benign refusals.** `Denied` is `benign: true`: an allow-list refusal does
  not spend the edge's error budget (rate and in-flight limits still apply).
  Content errors (`Invalid`, `PlaintextPassword`, `PrivateKey`, `TooLarge`) do.
- **Launch.** In a graph the process is Capsicum'd; the client holds the clone
  as a `directory` with `CloudInit.rearm_rights` (exact) and sends the
  descriptor, the server narrows its copy again to `REARM_RIGHTS`.
- **Typed wire.** Records only; a payload that does not decode traps the
  edge (privsep). Lists are bounded (`Privsep::Codec::MAX_ITEMS`, 65536), frames by the
  edge (`max_frame`, default 1 MiB).

## Notes

### SCI-1 A hostile clone, or a compromised client, aims `rearm` at the host
- Severity: high. Status: controlled.
- Impact without the service design: the client could pass any path; the clone could carry symlinks to the host's `/etc/ssh`, `/root`.
- Control: no path argument exists. The root is a descriptor chosen by the launcher or client; the service cannot reach anything outside what that descriptor (and the rights on it) covers. Symlinks that leave the root raise `SafeFS::SymlinkError` (mapped to `Api::Failed`); relative links inside work (`/home -> usr/home`). `hostid` removal needs `allow_hostid`.
- Test: "does not follow a hostile symlink tree out of the clone" and "works in capability mode and cannot open paths there".
- Residual: a running guest can modify the clone during a rearm; the clone must not be running. A client that hands the service a descriptor of the host's `/` makes it rearm the host: choose who may call (the edge's peer is the launcher's choice) and do not give the client descriptors of directories it should not rearm.

### SCI-2 The client chooses the policy
- Severity: medium. Status: controlled.
- Impact: a client that could set `allow_plaintext_passwords` would turn the 15.2 refusals off.
- Control: the opt-ins are constructor arguments of `Server`, not fields of the records. `PlaintextPassword` and `PrivateKey` errors carry the validation message (user name, key name; never the password or key).
- Test: "refuses clear-text passwords and private keys however the client asks".

### SCI-3 Own ISO writer
- Severity: medium. Status: controlled.
- libarchive's writer needs a path for its temporary file, so it cannot run after `cap_enter`. `Iso.build` computes the image in memory: a bug would produce an image the guest cannot read or reads wrongly (a wrong file name, truncated content).
- Control: a fixed table of the four seed file names (no client-chosen name reaches the image: `ArgumentError` otherwise), fixed layout copied from libarchive's, checked in specs by reading the image back with libarchive (names with Rock Ridge, contents, modes), by `file(1)`, and against `Seed#files`. All sizes are computed, not read.
- Residual: not mounted with `mount_cd9660` in the specs (needs root and `mdconfig`); run `spec/cloud_init/cloud_init_root_spec.cr`'s check against `Iso.build` output once as root before relying on it.

### SCI-4 YAML parsing in the service
- Severity: low. Status: controlled.
- Only `extra` values arrive as YAML text, and only when `allow_extra` is on. A parse error becomes `Api::Invalid`. libyaml is not run on any other client data (the typed fields are serialised, not parsed).
- Residual: libyaml bugs in the Capsicum process: the blast radius is the process, which has no ambient authority.

### SCI-5 Resources
- Severity: low. Status: controlled.
- `max_image` (4 MiB), list sizes (4096), edge `max_frame` and `max_in_flight`; a received root descriptor is closed when the call returns; the anonymous file is closed on every failure path, and the server closes its own copy after sending.

### SCI-6 Secrets in the returned image
- Severity: low. Status: controlled.
- The image holds password hashes, keys and commands. It leaves the process only as a descriptor limited to `read` and `seek` (no `write`, no `mmap`), so a client that passes it on cannot change it. The service wipes its own image buffer (`Seed.wipe`); the YAML `String`s cannot be wiped (Crystal strings are immutable).

### SCI-7 Content is trusted
- Severity: low. Status: accepted.
- `runcmd`, `write_files`, `users`, `sudo` rules and so on run as root in the guest at first boot. The service validates form, not intent (as in-process: PKG-18).
