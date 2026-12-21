# release: security notes

Part of the library-wide [threat model and review](../../../THREAT.md), which has the threat model, the shared controls (`SafeFS`, `AtomicFile`, fail-closed defaults) and the index of all findings. Usage is in the [README](README.md).

## Summary

5 findings: 4 fixed, 1 not-applicable.

| ID | Severity | Status | Finding |
|---|---|---|---|
| CORE-7 | medium | fixed | `release` downloader: unbounded body, https->http redirect downgrade, checksum from same channel, predictable `.part` file, `verify: false` |
| PKG-3 | medium | fixed | HTTP downloader follows https -> http redirects, and the checksum travels over the same channel |
| PKG-4 | medium | fixed | `.part` file opened with follow-symlink/truncate, resume trusts the existing part; verified file re-opened later (TOCTOU) |
| PKG-5 | low | fixed | Unbounded downloads and bodies, and no overall deadline |
| CORE-15 | info | not-applicable | HTTP client in `release/` does not cap redirects/headers per host and keeps no cookie jar (info), request headers copied |

## Also affected

Findings recorded under another module that touch this one:

- PKG-6 (medium, fixed): `archive_read_support_filter_all` enables external-program decompressors (PATH lookup) for untrusted input (see [src/freebsd/archive/THREAT.md](../archive/THREAT.md))

## Controls already in place

- release/image.cr:67 default mirror is `https://download.freebsd.org`; Crystal's `HTTP::Client` verifies TLS by default (no `tls:` override anywhere in release/).
- release/image.cr:85-86 `Image.new` validates `version` (`\A\d+\.\d+\z`) and `branch` (`\A[A-Z]+[0-9]*\z`). `file_name` and `url` are built only from these and from enums (image.cr:127-143). No traversal through `File.join(directory, file_name)` (image.cr:186).
- release/image.cr:108 `Image.parse` takes `File.basename` and matches an anchored whitelist regex (image.cr:68).
- release/http.cr:27 Only `http`/`https` schemes with a host are followed. http.cr:25 and :56-58 bound the redirect count (default 8).
- release/http.cr:32-35 `HTTP::Client.new(uri)` uses Crystal's default TLS client context (peer and hostname verification on). Connect, read and write timeouts are set (30 s). `OpenSSL::Error` is mapped to `DownloadError` (http.cr:51), so a failed TLS verification is not swallowed.
- release/http.cr:98,126 Download goes to `path.part` and is renamed on completion. http.cr:150-152 raises on a short download when the total is known.
- release/image.cr:189-201 Image checksum is verified after download. A mismatch deletes the file and raises. A cached file is reused only if its hash matches.
- release/checksum.cr:122-129 `Checksums.parse` accepts only the exact digest lengths (64/128 hex). Comparison is on algorithm and lower-cased hex (checksum.cr:90).
- release/image.cr:229 `fsync` of the extracted image by default. release/README.md:13 and release.cr:22-26 state plainly that CHECKSUM files are unsigned and only TLS vouches for them.

## Findings

### CORE-7 `release` downloader: unbounded body, https->http redirect downgrade, checksum from same channel, predictable `.part` file, `verify: false`
- Severity: medium
- Status: fixed
- Where: src/freebsd/release/http.cr:20-60 (redirects), 66-75 (`get_string` `gets_to_end`), 95-126 (`download`), release/image.cr:182-203, 205-230
- Class: network / checksum / DoS / filesystem
- Attacker / precondition: network attacker or malicious mirror (when a caller passes `http://` or a redirect points to one); local user able to write in the download directory.
- Impact: (a) a mirror or MITM can redirect `https://` to `http://` (the scheme check accepts both, http.cr:27) and then serve the image and the CHECKSUM file over plain HTTP, defeating verification, because the checksum is fetched from the same mirror and base URL (image.cr:163-165) rather than from a signed source (no GPG/`CHECKSUM.SHA256.asc`/signature check; the `checksum:` parameter exists but is optional). (b) `get_string`/`download` have no maximum size: a hostile server can exhaust memory (`gets_to_end`) or disk. (c) A 206 response is appended at the old offset without validating `Content-Range` start (http.cr:106-109); corruption is caught only when verification is on. (d) `path.part` is a predictable name opened with `File.open(part, "w"/"a")` (http.cr:110): follows a symlink planted by a local user in a shared directory (write as the caller, e.g. root) and uses mode 0666&~umask; `File.rename(part, path)` happens before any verification, so the final path contains unverified data until the caller verifies (image.cr:193-200 deletes it on mismatch, but a crash between leaves an unverified file at `path` that line 189 only reuses after re-verification, fine, but a later `extract` of a file the caller trusts is not re-verified). (e) `extract` to a device/path opens with `"w"` (image.cr:226) following symlinks, no O_NOFOLLOW; `verify: false` is one flag away.
- Evidence: http.cr:27 `uri.scheme.in?("http","https")`; no `max_bytes`; image.cr:182-203; checksum.cr only compares digests.
- Fix: refuse a redirect from https to http (and an initial `http://` unless `allow_insecure: true`); add `max_bytes:` (default a sane cap) to `get_string` and `download` (stop copying once exceeded, also compare `Content-Length`); validate `Content-Range: bytes <offset>-` on 206; open the `.part` with O_NOFOLLOW|O_CREAT (0600) and reject non-regular files; verify the digest of the `.part` before renaming into place; offer detached signature verification (`CHECKSUM.SHA256-FreeBSD-<ver>-<arch>.asc`/signify) and make `verify: false` loud in the docs.
- Control: see PKG-3 (https->http redirect refused, docs on unsigned checksum kept and sharpened), PKG-4 (exclusive 0600 `.part`, owner-verified resume, 206 Content-Range check, verify before rename, same-descriptor verify/extract, no-follow extract source/destination, 0700 directory) and PKG-5 (size caps, deadline). `verify: false` stays available and is documented as "exactly what the server sent".
- Test: spec/release/hardening_spec.cr (all examples listed under PKG-3/4/5); existing spec/release specs still pass (resume, 416, 200-restart, mismatch deletes, end-to-end extract).
- Residual risk / behaviour change: see PKG-3/PKG-4/PKG-5; additional public API: `Http.download_file`, `Image#download_file`, `max_bytes:`/`deadline:`/`checksum:` on download, `checksum:`/`follow_symlinks:` on extract/decompress.

### PKG-3 HTTP downloader follows https -> http redirects, and the checksum travels over the same channel
- Severity: medium
- Status: fixed
- Where: release/http.cr:27 (scheme check), :40-41 (redirect target), release/image.cr:67,83,158-165 (mirror, `fetch_checksum`).
- Class: network/crypto (TLS downgrade, checksum trust).
- Attacker / precondition: an on-path network attacker, or any party that can make the mirror/CDN answer with a redirect. The default mirror is HTTPS, but `Image.new(mirror: "http://...")` is accepted silently.
- Impact: after a `Location: http://...` redirect, the image and/or CHECKSUM file are fetched in clear text. An attacker controlling the CHECKSUM response (also downgraded) can serve a matching image. The result is a trojaned disk image that `Image#extract` writes to a device. The README says TLS is the only authenticity check, so the downgrade removes that check completely.
- Evidence: `uri.scheme.in?("http", "https")` is applied to every hop (http.cr:27). There is no check that a redirect from https stays on https, or that a redirect stays on the same host. `uri.resolve(location).to_s` is followed unconditionally. `Image#download` fetches the CHECKSUM through the same `Http.get` (image.cr:188, :159) with the same redirect rules.
- Fix: refuse a redirect from `https` to `http` (raise `DownloadError`). Optionally add `allow_insecure: false` and require `https` for the initial URL. Optionally pin redirects to the same host or an allow-list. Document that `mirror:` over http gives no authenticity.
- Control: `Http.get` (release/http.cr) tracks whether the previous hop was `https` and raises `DownloadError` ("refusing redirect from https to http") on a redirect to `http`. The CHECKSUM remains unsigned and fetched from the same mirror; docs (release.cr, release/README.md, `Http`, `Image#download`) state that verification detects corruption only and that an `http://` mirror gives no authenticity.
- Test: spec/release/hardening_spec.cr "refuses a redirect from https to http" (real TLS server with a throw-away cert), "still follows http to http redirects".
- Residual risk / behaviour change: an `http://` URL given by the caller (initial URL, `Image.new(mirror: "http://...")`) is still accepted, no `allow_insecure` switch was added (would break the local-server specs and callers with internal mirrors); no signature verification (FreeBSD does not sign VM-IMAGE checksums), pin `checksum:` for more.

### PKG-4 `.part` file opened with follow-symlink/truncate, resume trusts the existing part; verified file re-opened later (TOCTOU)
- Severity: medium (low when the target directory is root-owned and private)
- Status: fixed
- Where: release/http.cr:98-102 (part path, resume), :110 (`File.open(part, append ? "a" : "w")`), :107-111 (206 append), :126 (rename); release/image.cr:189-201 (verify after rename), :211-216 and :226 (`extract`/`decompress` re-open `source` and open `destination` with `"w"`).
- Class: filesystem (symlink following, predictable name, TOCTOU) and parsing untrusted input.
- Attacker / precondition: a local user with write access to the download directory (for example a shared cache directory), or a remote server for the 206 behaviour.
- Impact:
  - `<image>.part` is predictable. A pre-created symlink makes the root caller truncate or append to any file. A pre-created regular file is used as the resume prefix.
  - The rename and the checksum verification happen on the path, and `extract` later re-opens the same path. Another user can swap the file between `verify_file!` and `extract` (or between the "reuse if verified" check at image.cr:189 and the later `extract`). The attacker's file is then written to the destination device (for example `/dev/zvol/...`). The checksum no longer protects it.
  - A 206 reply is appended without checking `Content-Range` starts at `offset` (http.cr:107, `total_size` only reads the end), so a wrong range yields a corrupt image. Only the final checksum, if requested, catches it. With `verify: false` nothing does.
  - `Dir.mkdir_p(directory)` (image.cr:185) creates the directory with the default mode (umask-dependent).
- Evidence: `File.open` with `"w"`/`"a"` has no O_NOFOLLOW/O_EXCL. `part = path + ".part"` is deterministic. `verify_file!` and `extract` open the path separately.
- Fix: open the part with `O_NOFOLLOW` (and `O_EXCL` for a fresh download), mode 0600. After rename, either keep the verified fd and hand it to `extract`, or re-verify while reading. Validate that a 206 `Content-Range` begins at `offset`. Create the directory with explicit mode 0700.
- Control: new src/freebsd/release/files.cr. `Http.download_file` opens the directory once and handles `<name>.part` only through `openat/renameat/unlinkat` on that descriptor: a fresh part is created `O_EXCL|O_NOFOLLOW`, mode 0600 (an existing symlink or foreign file is unlinked first); an existing part is resumed only if it is a regular file, owned by the euid, not group/other-writable, link count 1. A 206 must carry `Content-Range: bytes <offset>-`, otherwise the part is discarded and `DownloadError` raised. The checksum (when given) is computed from the same descriptor that was written, before the rename; the rename is preceded by a dev/ino comparison of name and descriptor, and the function returns a read-only descriptor of the renamed inode (verified by dev/ino again). `Image#download_file` returns it, `Image.decompress(fd, dest)` unpacks it; `Image#extract(source, dest, checksum:)` opens the source `O_NOFOLLOW` (regular files only), hashes that descriptor and decompresses the same descriptor. Destination paths are opened `O_NOFOLLOW`, created 0600. The download directory is created 0700.
- Test: spec/release/hardening_spec.cr "does not write through a symlinked .part", "does not resume a .part that is not ours alone", "creates the part with mode 0600", "rejects a 206 whose Content-Range does not start at the offset", "verifies before renaming into place", "hands out the verified descriptor, not the name", "extract refuses symlinked sources and destinations, and checks the checksum on its descriptor".
- Residual risk / behaviour change: `Image#extract`/`Image.decompress` no longer follow a symlink as source or destination (`follow_symlinks: true` restores it); sources must be regular files; destinations are created 0600. `Http.download` leaves no `.part` behind when nothing was received. The old path-based `Image#download` + `Image#extract(path)` pair still has a by-name gap unless the caller uses `download_file` or `extract(checksum:)`; renaming by descriptor does not exist on FreeBSD, so a writer to the directory can still race the final rename (detected by the identity check, which raises).

### PKG-5 Unbounded downloads and bodies, and no overall deadline
- Severity: low
- Status: fixed
- Where: release/http.cr:69 (`response.body_io.gets_to_end`), :138-153 (`copy`), :21-23 (timeouts are per read), :99 (resume size).
- Class: resource exhaustion.
- Attacker / precondition: a malicious or compromised server, or one reached through a downgrade redirect (PKG-3).
- Impact: `get_string` (the CHECKSUM file) reads the whole body into memory with no cap. `download` writes whatever the server sends with no maximum size (disk fill). A server sending one byte every `timeout - 1` seconds is never cut off, because the timeout is per read, not total. Decompression in `Image#extract` is unbounded too (xz bomb written to a disk or device).
- Evidence: no length limit or deadline in the code above. When `Content-Length` is known the copy only checks `done != total` after the loop and does not stop early.
- Fix: cap `get_string` (CHECKSUM files are a few KB; for example 1 MiB). In `copy`, abort when `done` exceeds the declared total or a `max_size:` argument. Add an optional total deadline.
- Control: `Http.get_string` reads in 16 KiB blocks and raises `DownloadError` above `max_bytes` (default 1 MiB, also checks `Content-Length` first). `Http.download` caps at `max_bytes` (default 16 GiB; announced total checked before the copy, running count during it; more data than announced is an error; an over-limit part is deleted) and accepts `deadline:` (total time; checked on every read, so it is `deadline` plus at most one `timeout`). The same options exist on `Image#download`.
- Test: spec/release/hardening_spec.cr "caps get_string by Content-Length and by what actually arrives", "caps a download and leaves nothing behind", "stops a download that trickles past the deadline" (deadline 500 ms against a 4 s trickle, one-sided).
- Residual risk / behaviour change: no default `deadline`. Decompression in `Image#extract` is not bounded (an xz bomb is limited only by the destination; use a size-limited device/file).

### CORE-15 HTTP client in `release/` does not cap redirects/headers per host and keeps no cookie jar (info), request headers copied
- Severity: info
- Status: not-applicable
- Where: src/freebsd/release/http.cr:35-48
- Class: network
- Notes: redirect limit exists (8). `HTTP::Client.new(uri)` gets default TLS verification; `Authorization` is never set by the library so no credential leak on cross-host redirects. Nothing to fix beyond CORE-7.
- Control: no code to change; redirect limit 8 and default TLS verification exist, Authorization is never set. Remaining release/http.cr hardening is CORE-7 (pkg agent).
- Test: -
- Residual risk / behaviour change: Info. -
