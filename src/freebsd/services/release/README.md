# FreeBSD::Services::Release

The VM image downloader and verifier as a service. The client (which may be
sandboxed and have no network) asks for "FreeBSD 15.2 amd64 cloud-init UFS raw";
the service downloads it from an allowed mirror over https, verifies it and
writes it into a **directory descriptor** the client gave. It never opens a
path chosen by the client.

```crystal
require "freebsd/services/release"
```

It wraps `FreeBSD::Release` (`Image`, `Http`, `Checksum`, `Files`): download,
resume, redirects, checksum and rename logic are that module's.

## Commands

| Command | Arguments | Returns | Notes |
| --- | --- | --- | --- |
| `image_url` | `spec : ImageSpec` | URL (`String`) | nothing is fetched; the spec is checked against the allow-lists |
| `fetch` | `spec`, `dest : IO::FileDescriptor` (a directory), `verify : Bool` | `FetchResult` (`file_name`, `size`, `sha256`) | event `progress(done, total)` meanwhile; total 0 when unknown |
| `verify` | `dir : IO::FileDescriptor` (a directory), `file_name`, `sha256` | `FetchResult` | hashes a published image name in `dir` |

`Server.new(…, file_mode: 0o640)` sets the mode of a *finished* image (default
`0o600`; only `0o600` and `0o640` are accepted, so a policy can never make an
image world-readable or writable). The `.part` file stays `0600`; the mode is
applied through the verified descriptor of the renamed file, also when a
verified file was there already. Use `0o640` when the download directory
belongs to the group of the process that reads the image.

`ImageSpec` is a `Privsep::Fields` record: `version`, `branch`, `arch`
(`FreeBSD::Release::Arch`), `flavor` (`Flavor`), `fs` (`Fs`), `format`
(`DiskFormat`; the enums go over the wire by member name, so an unknown value
is a protocol violation, not a `Denied`) and `mirror` (`String?`, nil: the
handler's first mirror). `ImageSpec.release("15.2", arch: ...)` builds a
RELEASE spec.

```crystal
release = FreeBSD::Sandbox.release # Api::Client
release.on_progress { |done, total| STDERR.print "\r#{done}/#{total}" }
File.open("/var/cache/images") do |dir|
  result = release.fetch(FreeBSD::Services::Release::ImageSpec.release("15.2", flavor: FreeBSD::Release::Flavor::CloudInit), dir, true)
  puts "#{result.file_name} #{result.size} #{result.sha256}"
end
```

The image is the compressed `.xz` as published (decompress it with the
[archive service](../archive/README.md), which takes descriptors too).

| Error | Meaning |
| --- | --- |
| `Denied(what)` | (benign) outside the allow-lists: `version`, `branch`, `mirror`, `host` (a redirect left the mirror), `file_name`, `sha256`, `max_bytes` (no size limit configured) |
| `DownloadFailed(status)` | HTTP status, 0 for connection, TLS, timeout or size-limit failures |
| `ChecksumMismatch(file_name)` | the content does not match |
| `BadDestination` | `dest` / `dir` is not a directory |
| `NotFound(file_name)` | (benign) `verify`: no regular file of that name (a symlink is not followed) |

The checksum on the mirror is **not signed** (see
[release](../../release/README.md)): `verify: true` catches corruption and
truncation, TLS to the mirror is the only authenticity. Pin the digest
yourself with `verify` and a SHA-256 you got elsewhere.

## Limits (the handler)

`Server.new` takes the allow-lists. **Default: deny everything.**

```crystal
class MyRelease < FreeBSD::Services::Release::Server
  def initialize
    super(mirrors: ["https://download.freebsd.org"], versions: /15\.\d+/,
      branches: ["RELEASE"], max_bytes: 8_i64 << 30)
  end
end
```

| Setting | |
| --- | --- |
| `mirrors` | base URLs, **https only** (no user info, query or fragment; anything else raises `ArgumentError`); the first is the default. A request must name one of them exactly, and every URL the downloader requests, redirects included, must have the host and port of one of them, else `Denied("host")` before any connection |
| `versions` | a `Regex` the whole version must match (`/15\.\d+/`); none: nothing is allowed |
| `branches` | `RELEASE`, `BETA1`, ... ; none: nothing |
| `max_bytes` | size of one download (compressed), checked against `Content-Length` and the bytes received; 0: no download |
| `timeout`, `deadline`, `max_redirects` | 30 s per connect and read, 1 h per download, 4 redirects |

Architecture, flavor, file system and format are enums, decoded by the
codec; the file name is built by `Image`, never taken from the client.

## Starting it

**As a process of a graph that does not enter capability mode** (`sandbox
false`: it needs DNS, sockets and the TLS trust store). It runs as the
caller's own unprivileged user; add `user "_release"` to drop to another one
when the graph starts as root:

```crystal
FreeBSD::Sandbox.define do
  talks_to :release
  process :release do
    sandbox false
    serves FreeBSD::Services::Release::Api, with: -> {
      FreeBSD::Services::Release::Server.new(mirrors: ["https://download.freebsd.org"],
        versions: /15\.\d+/, branches: ["RELEASE"], max_bytes: 8_i64 << 30)
    }
    harden
  end
end
```

(`harden` is the default in a `process`; `sandbox false` prints
`sandbox[release]: PRIVILEGED PROCESS: capability mode is OFF` at start, which
is intended.) `spec/services/release_launch_spec.cr` runs this as a built
fixture against a local https mirror: `image_url`, `fetch` with `progress`
events, `verify`, a denied version and a checksum mismatch.

**As a standalone daemon** on a Unix socket (one handler per client):

```crystal
FreeBSD::Privsep::Daemon.run(FreeBSD::Services::Release::Api,
  -> { FreeBSD::Services::Release::Server.new(mirrors: ["https://download.freebsd.org"],
         versions: /15\.\d+/, branches: ["RELEASE"], max_bytes: 8_i64 << 30) },
  socket: "/var/run/release/release.sock", allow_uids: [1001])
```

The launch spec covers this path too (the client sends the destination
directory as a descriptor over the socket).

## Confinement

**Not Capsicum'd; unprivileged.** The service opens new TCP connections
(`socket`, `connect`, DNS) and loads the TLS trust store, all of which
capability mode forbids, so it cannot enter it (`spec/services/release_spec.cr`
shows `fetch` fails with `DownloadFailed` in capability mode). It runs as an
unprivileged user (`user "_release"`) that owns nothing but the directory it
is given, with `harden` (no ptrace, no core dumps) and, where available, a
`chroot` into an empty directory (the CA bundle and `/etc/resolv.conf` must
then be reachable; see the sandbox README, or use Casper `system.dns`).
What it can do after a compromise: talk to the network as that user and
write into the directory descriptor it holds. The allow-lists bound what a
*client* can make it do, not what an attacker inside the process can.

## Security

Threats, controls and residual risks: [THREAT.md](THREAT.md).
