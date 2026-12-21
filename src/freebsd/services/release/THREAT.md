# services/release: security notes

Part of the library-wide [threat model and review](../../../../THREAT.md), which has the threat model and the shared controls. Usage is in the [README](README.md). The in-process downloader is covered by [release/THREAT.md](../../release/THREAT.md); this file is about the service around it.

## Summary

Design notes for a new module; no review findings yet. 6 threats with controls, 6 residual risks.

## Threat

The service has the network, which its client (a sandboxed process) must not have. A compromised or malicious client must not be able to use it as a proxy or a file writer: to fetch arbitrary URLs (SSRF to internal hosts, data exfiltration through a URL), to write outside the directory it was given, or to make it download without bound. The mirror (or whoever sits on the path) is also untrusted: its bytes are only data, but its redirects and headers steer the downloader.

## Controls

- **Allow-lists, deny by default.** `Server.new` allows no mirror, no version, no branch and 0 bytes. The client names a mirror from the handler's list (exactly, or none for the default); version and branch are matched against the handler's pattern and list; architecture, flavor, file system and format are enums (the codec decodes them by member name; an unknown name is a protocol violation that traps the edge). The URL is built by `Image` from those, never taken from the client. (`spec`: "denies what is not configured, and sends no request": the mirror sees 0 requests.)
- **https only, mirror hosts pinned, redirects included.** Mirrors must be plain `https://` URLs (constructor raises otherwise). The downloader calls a URL check before every request, the first and each redirect target: scheme https, no user info, host and port of a configured mirror, else `Denied("host")` before any connection. The library additionally refuses an https to http redirect. This closes redirects to internal addresses or other hosts (spec: redirect to `localhost` instead of `127.0.0.1`, to plain http).
- **Destination only through the directory descriptor.** `fetch` and `verify` take a directory descriptor (checked with `fstat`: `BadDestination` otherwise). The file name comes from `Image#file_name` (a published-name pattern, no `/`), `Http.download_file_at` checks it is one plain name, and all operations are `openat`/`unlinkat`/`renameat` relative to the descriptor with `O_NOFOLLOW`: the `.part` file is created `O_EXCL` 0600 or resumed only when we own it and nobody else can write it, verified through the same descriptor and renamed into place after checking the name still leads to the inode written. A symlink with the image's name in the directory is replaced, not followed (spec).
- **Size and time bounds.** `max_bytes` (required: 0 means no download) against `Content-Length` and the received bytes, a per-read `timeout`, a total `deadline`, at most `max_redirects`. A failed or oversize download leaves no file.
- **Checksum.** With `verify` the SHA-256 from the mirror's CHECKSUM file is compared while the file is hashed through the written descriptor; a mismatch deletes the part (`ChecksumMismatch`). The reported `sha256` is the verified one (or computed when `verify` is false). `verify` takes a published image name only (pattern and the version allow-list) and opens it without following a symlink.
- **No leakage through errors.** Library errors (they contain URLs and socket messages) are mapped to `DownloadFailed(status)` and the other declared errors; nothing else crosses.
- **Not Capsicum'd, so keep it small.** It runs as an unprivileged user with `harden` (no ptrace, no core dumps). It holds no secrets and owns only the directory it is given.
- **Typed wire, benign refusals.** Records and enums cross as `Privsep::Fields` (no hand-written text encoding). Allow-list denials (`Denied`, `NotFound`) are *benign* errors: they do not spend the client's error budget, but the rate and in-flight limits still apply, so a client cannot flood through them. Failed downloads and checksum mismatches count. As a `Privsep::Daemon` the service is reachable only by the uids/gids in `allow_uids`/`allow_gids` (peer credentials checked before any byte is read), one handler per client.

## Residual risks

- **Process not in capability mode.** A memory bug in the HTTP, TLS or libarchive-free parsing path (Crystal's HTTP client, OpenSSL) gives an attacker the network as the service user and write access to the destination directory. Run it as a dedicated user, in a jail or chroot, with a firewall that only allows the mirrors.
- **Allow-listed hosts that resolve to internal addresses.** Pinning is by host name; DNS (or `/etc/hosts`) decides the address. A mirror host name an attacker controls can point inside. Use mirrors you control or a firewall.
- **Unsigned checksums.** The CHECKSUM file comes from the same mirror and is not signed: verification catches corruption, not a hostile mirror (see release/THREAT.md). Pin the digest (`verify` with a hash obtained elsewhere).
- **`verify: false` and `max_bytes` only bound size.** Without verification the bytes are whatever the mirror sent.
- **Concurrent fetches of the same image into one directory** race on the `.part` name; the exclusive create makes one of them fail (`DownloadFailed`), it does not corrupt the file. The service does not serialise them.
- **The directory descriptor's other contents.** The service writes `<image>` and `<image>.part` in it and `unlinkat`s only those names; a client that shares the directory with others should give each its own.
