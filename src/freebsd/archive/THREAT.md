# archive: security notes

Part of the library-wide [threat model and review](../../../THREAT.md), which has the threat model, the shared controls (`SafeFS`, `AtomicFile`, fail-closed defaults) and the index of all findings. Usage is in the [README](README.md).

## Summary

3 findings: 3 fixed.

| ID | Severity | Status | Finding |
|---|---|---|---|
| PKG-6 | medium | fixed | `archive_read_support_filter_all` enables external-program decompressors (PATH lookup) for untrusted input |
| PKG-7 | low | fixed | `Archive::Entry.from_handle` can raise `ArgumentError` on crafted headers |
| PKG-8 | info | fixed | Entry fields are raw and unsanitised, and carry setuid bits (informational, for consumers) |

## Controls already in place

- archive/reader.cr:49,58-69 The `Box`ed `Source` is held in `@source` and `@box` for the reader's lifetime. The read callback is a non-closure `Proc` and rescues every exception (`-1` plus `archive_set_error`). Exceptions do not unwind through libarchive here.
- archive/reader.cr:71-77 and writer.cr:61-66 The handle is freed on open failure. `close`/`finalize` are idempotent (`@closed`).
- archive/reader.cr:141 `archive_read_data` is bounded by `slice.size`. A negative return raises.
- archive/entry.cr:76-78 and :65 NULL pathname/uname/symlink pointers are handled (`str` returns nil, pathname falls back to `""`).
- archive/writer.cr:262-263 volume id is limited to 32 bytes and rejects `,`, so it cannot inject libarchive options. writer.cr:127 `add_file(io)` raises if the source ends early.
- archive/writer.cr:31 The iso9660 writer buffers in a libarchive temp file. libarchive's `__archive_mktemp` is mkstemp-based. I did not verify this in the binary.

## Findings

### PKG-6 `archive_read_support_filter_all` enables external-program decompressors (PATH lookup) for untrusted input
- Severity: medium (conditional on the tools being installed)
- Status: fixed
- Where: archive/reader.cr:52 (`archive_read_support_filter_all`), :53-57; used by `Reader.new`, `Reader.decompress`, `Image.decompress` (release/image.cr:244).
- Class: process execution (untrusted data selects a helper binary) and parsing untrusted input.
- Attacker / precondition: the archive or compressed stream is attacker controlled (for `Reader`; `Image.decompress` passes `filter: "xz"` but the filter check happens after libarchive already auto-detected and possibly spawned a helper). A helper (`lrzip`, `grzip`, `lzop`) is installed and found in the caller's `PATH`.
- Impact: libarchive forks and execs `lrzip -d -q`, `grzip -d` or `lzop -d` through `PATH` (and the inherited environment) on data with the matching magic bytes. That runs a third-party parser on untrusted input with the caller's privileges and fd table. It is an extra attack surface, a PATH-hijack primitive, and a fd-inheritance risk.
- Evidence: I verified that the base `/usr/lib/libarchive.so.7` contains the strings `lzop -d`, `grzip -d`, `lrzip -d -q` (strings output). `support_filter_all` registers all filters, including those. The code never restricts the set.
- Fix: register only the filters needed (`archive_read_support_filter_xz`/`zstd`/`gzip`/`bzip2`, and `none`), or expose them as arguments. For `Image` use `archive_read_support_filter_xz` only. Likewise register only the formats needed instead of `format_all` (the large 7zip/rar/lha parsers).
- Control: archive/reader.cr `Reader.enable_filters` registers only the filters implemented inside libarchive (gzip, bzip2, xz, lzma, zstd, lz4, compress) instead of `archive_read_support_filter_all`, so lzop/grzip/lrzip (and lzip built without liblzma) are never spawned from untrusted input. lib_archive.cr declares the individual `archive_read_support_filter_*` functions.
- Test: spec/archive/hardening_spec.cr "does not run helper programs found through PATH for lzop/grzip/lrzip input" (fake helpers first in PATH, marker file; fails against `filter_all`), "still reads gzip, bzip2, xz, zstd and compress input"; existing round trip/xz specs.
- Residual risk / behaviour change: input in lzop/grzip/lrzip format is now passed through as raw bytes (or fails) instead of being decompressed. A libarchive built without liblzma/bzip2/zstd/lz4 could still fall back to an external program for those four; the FreeBSD base libarchive has them built in. `archive_read_support_format_all` is unchanged (formats not narrowed).

### PKG-7 `Archive::Entry.from_handle` can raise `ArgumentError` on crafted headers
- Severity: low
- Status: fixed
- Where: archive/entry.cr:64 (`Time.unix(archive_entry_mtime.to_i64)`), :66 (`mode & 0o7777`).
- Class: parsing untrusted input.
- Attacker / precondition: a crafted tar/pax/zip with an out-of-range mtime.
- Impact: `Reader#next_entry` raises `ArgumentError` instead of the documented `ReadError`. Callers that rescue only `Archive::Error` crash. I verified `Time.unix(2**62)` and `Time.unix(-2**63+1)` raise `ArgumentError` in this Crystal. After the raise `@entry_open` stays true and the entry is half-consumed.
- Fix: clamp the mtime to a valid range or rescue and map to `ReadError` in `Entry.from_handle`.
- Control: `Entry.from_handle` (archive/entry.cr) clamps the mtime to the years 1..9999 (`Entry::MIN_UNIX`/`MAX_UNIX`) before `Time.unix`, so crafted headers no longer raise `ArgumentError` out of `next_entry`.
- Test: spec/archive/hardening_spec.cr "clamps an mtime beyond year 9999 instead of raising ArgumentError" (hand-built tar with a pax mtime of 1e17).
- Residual risk / behaviour change: such an entry reports 9999-12-31 as its mtime.

### PKG-8 Entry fields are raw and unsanitised, and carry setuid bits (informational, for consumers)
- Severity: info
- Status: fixed
- Where: archive/entry.cr:18,24,31,65-70; archive/writer.cr:172,182 (`add_file`/`add_symlink` pass paths and targets unvalidated, an embedded NUL truncates the string at the C boundary).
- Class: filesystem (path traversal if a consumer extracts).
- Attacker / precondition: a consumer that extracts `entry.path` to disk, or a producer that builds archives from untrusted names.
- Impact: `entry.path` may be absolute, contain `..`, or be a symlink with an arbitrary target. `entry.mode` keeps setuid/setgid/sticky (`& 0o7777`), despite the doc "permission bits". Nothing in this library extracts, so it is not exploitable here. The README does not warn consumers.
- Fix: document it (README and `Entry` docs), or add `Entry#safe_path?` and mask the mode to 0o777 by default.
- Control: documentation only. `Archive::Entry` doc comment and archive/README.md state that path/symlink_target/mode are raw (absolute paths, `..`, setuid bits) and that consumers that extract must sanitise; the `mode` doc says it includes setuid/setgid/sticky. No code extracts entries.
- Test: n/a
- Residual risk / behaviour change: none (info finding, consumers' responsibility).
