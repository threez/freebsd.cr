# services/archive: security notes

Part of the library-wide [threat model and review](../../../../THREAT.md), which has the threat model and the shared controls. Usage is in the [README](README.md). The in-process parser is covered by [archive/THREAT.md](../../archive/THREAT.md); this file is about the service that isolates it.

## Summary

Design notes for a new module; no review findings yet. 6 threats with controls, 5 residual risks.

## Threat

The input is attacker controlled: a malicious archive or compressed stream. libarchive is a large C parser (tens of formats, several decompressors). A memory-safety bug in it gives the attacker code execution in whichever process parses. In the library process that is everything the process holds (keys, descriptors, the network); in this service it is a process with no privileges at all.

The client is trusted to pick the descriptors, but not to be honest about sizes: limits are the handler's, a client can only lower them.

## Controls

- **Capsicum capability mode, no ambient authority.** The service opens no path and no socket and runs no program; it works on `input` and `output` given to it. After a compromise the attacker can read the input and write the output, nothing else. Verified in `spec/services/archive_spec.cr` ("in Capsicum capability mode"): `list`, `read_entry`, `decompress` for xz, zstd, gzip, bzip2 run after `Capsicum.sandbox!`, and `File.open` fails.
- **Only built-in decompressors.** `Reader.enable_filters` registers just the filters implemented inside libarchive, and only the ones in the handler's allow-list (`filters:`), never `archive_read_support_filter_all` (which would fork `lzop`, `grzip`, `lrzip` found through `PATH`). A compression that is not allowed is not registered: the input is then just not undone (`BadArchive` for `decompress`).
- **No nested decompression for `decompress`.** The command accepts exactly one layer of the named compression (`filter_names` minus the identity layer); a stream inside a stream is `BadArchive`.
- **Deny by default.** `Server.new` with no arguments allows no compression and has every numeric limit at 0, so every command is refused (`spec`: "allows nothing"). An unknown filter name raises `ArgumentError` at construction.
- **Decompression bombs.** `max_total_bytes` is checked (a) against the declared size of an entry before libarchive decompresses it to skip or read it, (b) against the bytes libarchive consumed (`Reader#uncompressed_bytes`, `archive_filter_bytes` of the outermost filter), (c) against the bytes written. `max_entries` bounds the headers (millions of empty entries). `max_entry_bytes` and the client's `max_bytes` bound what `read_entry` writes; `decompress` writes at most `min(max_bytes, max_total_bytes)`. A 64 MiB bomb of a few KiB is refused without being inflated (spec).
- **Bounded results.** A `list` page is cut at an estimated 640 KiB and at the page size the client asked for, so a reply never exceeds the edge's frame limit (1 MiB; a larger frame would trap the edge). Every path, owner name and link target is limited to `max_path_bytes`.
- **No leakage through errors.** Only declared errors with fixed fields cross; the libarchive message (which can contain attacker-chosen path text) does not. An undeclared exception reaches the client as `internal error`.
- **Wire decoding is defensive** (privsep codec): integers are range checked, types checked, descriptors counted per command.
- **Output descriptor only.** The service never creates, truncates or renames anything: it writes at the current position of the descriptor it was given.
- **Typed wire, benign refusals.** Entries and pages cross as `Privsep::Fields` records (enum by name, `Time`, `Array`): no hand-written codec, and the decoder's count cap (`Codec::MAX_ITEMS`) bounds a page. `FilterDenied`, `LimitExceeded` and `NotFound` are *benign*: they do not spend the client's error budget (rate and in-flight limits still apply). `BadArchive` is not benign: a client that feeds the parser garbage is trapped after the budget. Launched as a `Sandbox.define` process the service is in capability mode (spec: `archive_launch_spec.cr` probes it from inside); as a `Privsep::Daemon` it is an ordinary process unless the operator calls `Capsicum.sandbox!` after `start`.

## Residual risks

- **CPU and memory of one libarchive call are not bounded** by the service. A single call can be slow (a pathological compressed block) or allocate (a 7-zip or xz dictionary of up to the format maximum, a large header). Set `RLIMIT_CPU` and `RLIMIT_DATA` in the launcher; the edge's rpc `timeout` (5 or 30 minutes) only makes the client give up, it does not stop the service process.
- **Declared size for formats that do not declare one** (raw streams) is only caught by the consumed-bytes and written-bytes checks, which run between reads: one 64 KiB chunk can be inflated beyond the limit before the check, not more.
- **Output is raw, entry fields are raw.** The service does not sanitise paths, modes or links (absolute paths, `..`, setuid bits, symlinks); a client that extracts must (see archive PKG-8). `read_entry` matches `path` byte for byte and returns the first match of a duplicated name.
- **Shared file offset.** The descriptor given is the client's open file; the service moves its offset. A client that forgets to `rewind` reads a "truncated archive" (`BadArchive`), not a wrong one.
- **A descriptor for the wrong thing.** `output` may be a socket or device the client chose; the service does not check what it is. The launcher limits the rights (`cap_rights_limit`) of what it passes.
