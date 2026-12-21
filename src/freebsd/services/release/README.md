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

`ImageSpec` is `version`, `branch`, `arch` (`amd64 aarch64 riscv64`), `flavor`
(`plain cloudinit`), `fs` (`ufs zfs`), `format` (`raw qcow2 vhd vmdk`) and
`mirror` (empty: the handler's first mirror). `ImageSpec.release("15.2", arch: ...)`
builds a RELEASE spec.

```crystal
release = FreeBSD::Sandbox.release # Api::Client
release.on_progress { |done, total| STDERR.print "\r#{done}/#{total}" }
File.open("/var/cache/images") do |dir|
  result = release.fetch(FreeBSD::Services::Release::ImageSpec.release("15.2", flavor: "cloudinit"), dir, true)
  puts "#{result.file_name} #{result.size} #{result.sha256}"
end
```

The image is the compressed `.xz` as published (decompress it with the
[archive service](../archive/README.md), which takes descriptors too).

| Error | Meaning |
| --- | --- |
| `Denied(what)` | outside the allow-lists: `version`, `branch`, `arch`, `flavor`, `fs`, `format`, `mirror`, `host` (a redirect left the mirror), `file_name`, `sha256`, `max_bytes` (no size limit configured) |
| `DownloadFailed(status)` | HTTP status, 0 for connection, TLS, timeout or size-limit failures |
| `ChecksumMismatch(file_name)` | the content does not match |
| `BadDestination` | `dest` / `dir` is not a directory |
| `NotFound(file_name)` | `verify`: no regular file of that name (a symlink is not followed) |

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

Architecture, flavor, file system and format are finite and checked by name;
the file name is built by `Image`, never taken from the client.

## Starting it

As a standalone daemon on a Unix socket, or as a process of a graph that
does **not** enter capability mode (a child of `Sandbox.define` enters
it today; the privileged/uncapsicumed process kind of the privsep rework is
what this service needs). The handler is a subclass with the allow-lists:

```crystal
FreeBSD::Sandbox.define do
  talks_to :release
  process :release do
    serves FreeBSD::Services::Release::Api, with: MyRelease
    user "_release"
    harden
  end
end
```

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
