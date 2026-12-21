# fstab: security notes

Part of the library-wide [threat model and review](../../../THREAT.md), which has the threat model, the shared controls (`SafeFS`, `AtomicFile`, fail-closed defaults) and the index of all findings. Usage is in the [README](README.md).

## Summary

2 findings: 2 fixed.

| ID | Severity | Status | Finding |
|---|---|---|---|
| FS-1 | low | fixed | Fstab#write inherits all AtomicFile weaknesses (symlink replaced, no fsync, non-exclusive temp, path chmod/chown) |
| FS-2 | low | fixed | Fstab entries: vfstype, options and `#` are written unescaped (line/field injection) |

## Also affected

Findings recorded under another module that touch this one:

- CORE-4 (medium, fixed): `AtomicFile.write_if_changed`: symlink/hardlink/metadata handling, no O_EXCL, no fsync, TOCTOU (see [THREAT.md](../../../THREAT.md))

## Controls already in place

- src/freebsd/fstab/entry.cr:157-160 and fstab/vis.cr:56-67 spec and file fields are vis(3) encoded on write (space, tab, newline, control bytes, backslash become `\NNN`)
- src/freebsd/fstab/entry.cr:185-189 `Entry.parse` rejects lines with fewer than 4 fields or no rw/ro/rq/sw/xx; fstab/table.cr:39-41 `strict:` raises `ParseError` instead of keeping the line
- src/freebsd/fstab/entry.cr:164-166 and table.cr:131-135 unchanged entries, comments and rejected lines are written back byte-for-byte (a rewrite cannot silently alter lines the caller did not touch)
- src/freebsd/fstab/vis.cr:14,46 decode is bounds-checked (`i + 1 >= bytes.size`, `j < bytes.size`) and masks octal to a byte

## Findings

### FS-1 Fstab#write inherits all AtomicFile weaknesses (symlink replaced, no fsync, non-exclusive temp, path chmod/chown)
- Severity: low
- Status: fixed
- Where: src/freebsd/fstab/table.cr:141-144 (calls src/freebsd/atomic_file.cr:20-39)
- Class: filesystem
- Attacker / precondition: anyone who can write to the directory of the target (default `/etc` is root only, so this needs a caller that passes another path) or a power loss/crash during the write. The default target `/etc/fstab` cannot be exploited by an unprivileged user.
- Impact: (a) if `/etc/fstab` is a symlink, `File.read` follows it but `File.rename(tmp, path)` replaces the symlink with a regular file, the real file is not updated; (b) no fsync of the temp file or the directory before/after rename, so a crash can leave a zero-length or partial `/etc/fstab` (system fails to mount filesystems at the next boot); (c) the temp file is created by `File.write` (no `O_EXCL`, no `O_NOFOLLOW`), and `chmod`/`chown` are applied by path afterwards; the name has only `pid` + 32 random bits, so a writer in the same directory has to guess it, but a hit follows a planted symlink; (d) `File.info?`/`File.read` (check) vs `rename` (use) is a TOCTOU, and an interleaved writer's change is lost; (e) `File.chown ... rescue nil` (atomic_file.cr:33) hides a failure to keep the owner, so the new file can silently end up owned by the caller instead of the original owner.
- Evidence: atomic_file.cr:21-22 (stat + read by path), :29 temp name, :31 `File.write(tmp, ...)` with default flags, :32-33 path-based chmod/chown, :34 rename, no `fsync` anywhere in the file. fstab/table.cr:143 passes `target` straight through.
- Fix: in `AtomicFile`: `open(tmp, O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC, 0o600)`, `fchmod`/`fchown` on the fd, `fsync` the fd, `rename`, `fsync` the directory fd; resolve a symlink target first (`File.realpath` or `readlink`) so the link survives; do not swallow chown errors when the original owner differs from the process uid. Fstab itself needs no change once AtomicFile is fixed.
- Control: `Fstab::Table#write` goes through `AtomicFile.write_if_changed` (rebuilt on SafeFS: O_EXCL|O_NOFOLLOW temp, fchmod/fchown on the fd, fsync of file and directory, rename). A symlink at the target now raises `SafeFS::SymlinkError`; `write(..., follow_symlinks: true)` resolves a trusted link once and writes the target (src/freebsd/fstab/table.cr:137-146). The text is validated before anything is written (FS-2).
- Test: spec/fstab/fstab_spec.cr "FreeBSD::Fstab hardening": "does not replace a symlinked fstab unless asked", "does not write anything when an entry is invalid".
- Residual risk / behaviour change: writing a symlinked /etc/fstab now raises unless `follow_symlinks: true`. Two concurrent writers still last-writer-wins (documented in AtomicFile).

### FS-2 Fstab entries: vfstype, options and `#` are written unescaped (line/field injection)
- Severity: low
- Status: fixed
- Where: src/freebsd/fstab/entry.cr:157-160 (`to_s`), :44,56,111-119 (options), vis.cr:57,60 (encode set)
- Class: parsing untrusted input / injection into generated config
- Attacker / precondition: a caller that builds `Entry` values from untrusted strings (for example a jail or VM name, a user-supplied mount option) and writes the table as root.
- Impact: `to_s` only vis-encodes `spec` and `file`. `vfstype` is written as is, and each option as is joined with `,`. A value containing a newline, tab or space injects a new fstab line or shifts fields, for example `Entry.new("/dev/ada0p2", "/data", "ufs", ["rw", "\n/dev/ada1 / ufs rw 1 1"])` writes a second line that replaces the mount of `/`. Also `Vis.encode` does not escape a leading `#`: a spec or file starting with `#` turns the written line into a comment (the entry disappears, for example a protection like `nosuid` line is lost); `parse` stops at a field that starts with `#` (entry.cr:182) so even a `#` after a tab ends the line.
- Evidence: entry.cr:158-159 `io << Vis.encode(spec) << '\t' << Vis.encode(file) << '\t' << vfstype << '\t'; io << mntops`; `set_option`/`options` have no validation; `Entry.new` raises nothing for blanks.
- Fix: in `Entry#initialize` and the option setters raise `ArgumentError` when `vfstype` or any option matches `/[\s#]/` (options also must not contain `,`), and have `Vis.encode` also escape a leading `#`. Same check on `freq`/`passno` is not needed (Int32).
- Control: `Entry#validate!` (called by `Entry#to_s`, so by every write of a changed or added entry) raises `ArgumentError` for an empty spec/file, an empty/blank/`#`/`,`/control/NUL `vfstype`, no options, or an option that is empty, contains blank, `#`, `,`, a control byte or NUL; `set_option` checks too (src/freebsd/fstab/entry.cr:155-195). `Vis.encode` also escapes a leading `#` as `\043` so a spec/file cannot turn the line into a comment (src/freebsd/fstab/vis.cr:53-65). Unchanged parsed lines keep their original text.
- Test: spec/fstab/fstab_spec.cr "refuses options and vfstype that would inject a line or field", "encodes a leading # so the line is not a comment".
- Residual risk / behaviour change: `Entry#to_s`/`Table#write` can now raise `ArgumentError` for entries that used to be written (and were broken). Entries mutated through the public `options` array are caught at write time, not at mutation.
