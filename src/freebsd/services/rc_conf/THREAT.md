# services/rc_conf: security notes

Part of the library-wide [threat model](../../../../THREAT.md) (shared controls: `SafeFS`, `AtomicFile`, fail-closed defaults). Usage is in the [README](README.md); the in-process code it wraps is [rc](../../rc/THREAT.md).

## Summary

6 notes: 5 controlled, 1 residual (accepted).

| ID | Severity | Status | Note |
|---|---|---|---|
| SRC-1 | high | controlled | A compromised client must only change allowed variables in allowed files |
| SRC-2 | high | controlled | A hostile target (jail or guest disk) must not redirect an edit out of itself |
| SRC-3 | medium | controlled | A value must never become shell code |
| SRC-4 | medium | accepted | Allowed variables can still run code (`*_flags`, `*_program`) |
| SRC-5 | low | controlled | Reading through `load`/`enabled` leaks only allowed names |
| SRC-6 | low | controlled | Resource use and malformed input |

## Threat

Clients: the provisioning program (can be compromised). Inputs: names, values
and file names. The target tree (`/etc` of a clone, a jail) is controlled by
the guest. The service should give a compromised client the ability to flip
the variables it was configured for, nothing else.

## Controls

- **Default deny.** `variables` and `files` start empty, `write` is false. A
  denied call raises `Api::Denied` before any file is touched (specs check the
  files are unchanged).
- **Descriptors, not paths.** The only access is through the two directory
  descriptors; `RC::Conf::Roots#locate` maps `/etc/...` and
  `/usr/local/etc/...` and refuses everything else (reads as missing, writes
  raise `InvalidNameError`). Capability mode makes the kernel enforce it.
- **No symlinks.** `SafeFS` walks with `O_NOFOLLOW`; a symlink anywhere,
  including the file itself, raises `SymlinkError` (`Api::Failed`). The
  temporary file is created `O_EXCL`, renamed over the target; mode and owner
  of an existing file are kept.
- **Normalised paths.** `file` is reduced to components (`..` and NUL are
  refused) and the normalised path is what the allow-list sees and what is used.
- **Narrowing only (`limit_variables`, `limit_files`).** A client can shrink the
  variables and files of its handler (`Privsep::Allow`, never widen); a name
  the configuration does not allow is `NotCapable`. Every operation checks the
  limit as well as the allow-list. In a graph process the handler is shared by
  its edges; with `Privsep::Daemon` each client has its own.
- **Benign refusals.** `Denied` and `NotCapable` are `benign: true`: they do not
  spend the edge's error budget (rate and in-flight limits still apply).
- **Launch.** The target directory is a `directory` directive of the process
  (opened before `cap_enter` with `RcConf.directory_rights`, exact rights); the
  handler is built by a factory after `cap_enter` and works on duplicates
  limited again to `READ_RIGHTS` or `WRITE_RIGHTS`.
- **Rights.** The handler's descriptors are limited (`READ_RIGHTS`,
  `WRITE_RIGHTS`); a read-only handler has no write right at all.

## Notes

### SRC-1 Allow-lists
- Status: controlled. Names are matched as exact strings or `*` patterns over `[A-Za-z0-9_]` (files: any character but `/`), regexes are anchored. `*` can never match a path separator or shell syntax. Tested for the matcher, for variables and files not on the list, for `/etc/passwd`, `/boot/loader.conf`, `/etc/rc.conf.local`.
- Residual: the lists are the policy; a list of `*` for names with a list of every file is "allow everything under the two directories".

### SRC-2 Hostile target
- Status: controlled. A symlinked `etc/rc.conf.d`, a symlinked `etc/rc.conf`: `Failed`, nothing outside changes. No `..`, no absolute path escapes (the kernel confines lookups in capability mode, and `locate` only accepts the two prefixes).
- Residual: a guest that runs while it is edited can race the service; the last writer wins (as sysrc(8)).

### SRC-3 Values
- Status: controlled. `RC::Conf.quote` escapes `\`, `"`, `$` and backtick; values are stored literally and read back literally. `max_value` bounds the size. A NUL byte cannot reach the service (nvlist strings end at NUL: the client's value is cut there).

### SRC-4 Variables that run code
- Status: accepted (policy).
- Setting `<service>_flags`, `_program`, `_env`, `_chroot`, `_user`, `_enable` of a service changes what runs as root at the next start; with the `rc_service` service the start can be requested by the same client. Do not list wildcards beyond `*_enable`; for the rest list the exact names. The service cannot know which variable is dangerous.

### SRC-5 Reads
- Status: controlled. `load` filters to allowed names; `enabled` needs `<service>_enable` allowed; `get` needs both name and file allowed. Reads are also bounded to the two directories and capped (`MAX_FILE`, 4 MiB).

### SRC-6 Resources and malformed input
- Status: controlled. `max_value`, `RC::Conf::MAX_FILE`, edge `max_frame`/`rate`, `NAME_RE` for names, `check_service` for service names; a descriptor that is not a directory is refused at construction.
