# capsicum: security notes

Part of the library-wide [threat model and review](../../../THREAT.md), which has the threat model, the shared controls (`SafeFS`, `AtomicFile`, fail-closed defaults) and the index of all findings. Usage is in the [README](README.md).

## Summary

1 findings: 1 fixed.

| ID | Severity | Status | Finding |
|---|---|---|---|
| SBX-10 | low | fixed | Path strings reach `*at` syscalls without NUL check; no `O_NOFOLLOW`/`O_EXCL` for sandbox writes |

## Also affected

Findings recorded under another module that touch this one:

- SBX-8 (low, partly-fixed): No inherited-fd sweep before `cap_enter`; `open` directive hands out full-rights fds by default (see [THREAT.md](../../../THREAT.md))
- SBX-14 (low, fixed): Several descriptors are created without close-on-exec (see [src/freebsd/casper/THREAT.md](../casper/THREAT.md))

## Controls already in place

- src/freebsd/capsicum/capability.cr:15-17 `cap_enter` result is checked and raised (fail closed). capability.cr:195-203 `cap_rights_limit` result is checked and raised. capability.cr:243-263 ioctl/fcntl limits exist (an empty list forbids all ioctls).
- src/freebsd/capsicum/directory.cr:99 directory fd opened `O_DIRECTORY|O_CLOEXEC`. directory.cr:105-113 rights are applied immediately and the fd is closed if applying fails.
- src/freebsd/capsicum/directory.cr:125 and 423 default rights union and `O_RESOLVE_BENEATH` on every `openat`. directory.cr:201, 232, 249 `AT_RESOLVE_BENEATH` on fstatat/faccessat/unlinkat. directory.cr:311 `opendir_at` uses `O_RESOLVE_BENEATH|O_CLOEXEC`.
- src/freebsd/capsicum/directory.cr:469-494 `directory_for` accepts only absolute paths, normalises them lexically and rejects sibling-prefix matches (`/variant` vs `/var`). Anything that does not match falls through to libc, which returns ECAPMODE inside the sandbox.
- src/freebsd/capsicum/integrate/sqlite.cr:227, 239, 248-252, 262, 277-278 SQLite open/access/stat/lstat/unlink/openDirectory are forced beneath the registered directory fd.
- src/freebsd/capsicum/process_descriptor.cr:221 and 230 pdfork child ends with `_exit` (no atexit handlers). The `wait` loop handles EINTR with the remaining timeout (113-114).

## Findings

### SBX-10 Path strings reach `*at` syscalls without NUL check; no `O_NOFOLLOW`/`O_EXCL` for sandbox writes
- Severity: low
- Status: fixed
- Where: src/freebsd/capsicum/directory.cr:159 (`openat`), 205 (`fstatat`), 232 (`faccessat`), 249 (`unlinkat`), 309 (`openat` in `opendir_at`); capsicum/integrate/file.cr:35-46; capsicum/integrate/sqlite.cr:227; casper/fileargs.cr:122, 156, 171; directory.cr:388-398 (`open_flag` offers only `O_CREAT|O_TRUNC` and `O_CREAT|O_APPEND`)
- Class: filesystem (symlink/hardlink) / memory safety (unterminated or truncated C strings)
- Attacker / precondition: a sandboxed program that checks a path (suffix, allow-list) and then calls `Directory#open`/`File.open`; or code that writes into a directory that other users can write to.
- Impact: Crystal's own `File.open` calls `check_no_null_byte` (stdlib unix/file.cr:19). The overridden `Crystal::System::File.open/info?/exists?/delete` hooks and the `Directory` methods pass the String straight to C, so `"evil\0.png"` is truncated to `evil` after the caller's suffix check. `O_RESOLVE_BENEATH` keeps the result beneath the directory fd but does not stop symlinks or hardlinks inside it; sandbox writes cannot ask for `O_NOFOLLOW` or `O_EXCL` (no `x` mode), so a "w" open truncates whatever an in-directory link points to.
- Evidence: no `check_no_null_byte`/`includes?('\0')` in the six areas.
- Fix: reject paths containing NUL at the top of `open_fd`/`info?`/`accessible?`/`delete`/`opendir_at` and in the hooks (raise `ArgumentError`). Add `exclusive:`/`nofollow:` options (map to `O_EXCL`/`O_NOFOLLOW`) to `open_fd`.
- Control: new `FreeBSD::Capsicum.check_path!` (capsicum/errors.cr) raises `ArgumentError` on a NUL byte. Called in `Directory.open`, `open_fd`/`open`/`open_io`, `info?`, `accessible?`/`exists?`, `delete`, `opendir_at`, in `Capsicum.directory_for` (so the File.open/info?/exists?/delete hooks refuse it), and in `FileArgs#open_fd`/`lstat`/`realpath`. `Directory#open_fd`/`open`/`open_io` gain `nofollow:` (`O_NOFOLLOW`) and `exclusive:` (`O_EXCL`, creating modes only).
- Test: spec/capsicum/sbx_hardening_spec.cr "rejects a relative path with a NUL byte in every method", "rejects a NUL in a path routed through File.open / File.info? hooks", "nofollow: true refuses to write through a planted symlink" (also shows the default still follows the link), "exclusive: true refuses to open an existing name and creates a new one", "keeps ordinary reads and writes working"; spec/casper "rejects a path with a NUL byte" (fileargs).
- Residual risk / behaviour change: `nofollow`/`exclusive` are opt-in (default behaviour unchanged); hard links planted by another user are not detected. SQLite integration paths are C strings and cannot carry a NUL, so no change was needed there. A NUL path that used to be silently truncated now raises.
