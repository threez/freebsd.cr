# FreeBSD::Services::Archive

The archive parser and decompressor as a service: libarchive reading
**untrusted** tar, cpio, zip, ISO 9660, ... archives and xz, zstd, gzip,
bzip2, ... streams in a process of its own that holds no privileges and runs
in Capsicum capability mode. The caller talks to it over a typed
[privsep](../../privsep/README.md) edge; every argument is an nvlist value or
a descriptor, never a path.

```crystal
require "freebsd/services/archive"
```

It wraps `FreeBSD::Archive::Reader`; nothing in the service parses a format
itself.

## Commands

| Command | Arguments | Returns | Notes |
| --- | --- | --- | --- |
| `list` | `input : IO::FileDescriptor`, `offset : UInt32`, `max_entries : UInt32` | `Listing` (`entries : Array(EntryInfo)`, `more? : Bool`) | one page; `Services::Archive.each_entry(client, input)` walks all pages |
| `read_entry` | `input`, `path : String`, `output : IO::FileDescriptor`, `max_bytes : UInt64` | bytes written (`UInt64`) | first regular file called `path`; data goes to `output` |
| `decompress` | `input`, `output`, `filter : String`, `max_bytes : UInt64` | bytes written | one raw compressed stream; `filter` is the compression the input must have |

`EntryInfo` carries `path`, `kind` (`type` gives the `Archive::EntryType`),
`size` (`size?` is nil when the format stores none), `mode`, `mtime`, `uid`,
`gid`, `uname`, `gname`, `symlink_target`: the header as the archive says it
(raw: absolute paths, `..` and setuid bits are passed on; the consumer must
sanitise before it extracts).

Declared errors (the only ones whose content crosses the edge):

| Error | Meaning |
| --- | --- |
| `FilterDenied(filter)` | the compression is not in the handler's allow-list |
| `LimitExceeded(what)` | `entries`, `total_bytes`, `entry_bytes`, `output`, `path` or `max_entries` (a page size of 0) |
| `NotFound(path)` | no regular file of that path |
| `BadArchive` | corrupt, truncated or unknown archive or compression, or not the compression named |
| `OutputFailed` | writing `output` failed |

The service reads `input` from its **current position**. The offset is shared
with the client's descriptor (they are the same open file), so `rewind`
between calls. It writes `output` from its current position and does not
truncate it. After `LimitExceeded("output")` the descriptor holds the bytes
up to the limit: treat it as garbage.

## Limits (the handler)

`Server.new` takes the limits and the allow-list. **Default: deny
everything.** No compression is allowed and every numeric limit is 0, which
refuses the command it limits. A client may ask for less (`max_bytes`,
`max_entries`), never for more.

```crystal
class MyArchive < FreeBSD::Services::Archive::Server
  def initialize
    super(filters: ["xz", "zstd", "gzip", "bzip2"], max_entries: 100_000,
      max_entry_bytes: 1_u64 << 30, max_total_bytes: 4_u64 << 30)
  end
end
```

| Setting | Limits |
| --- | --- |
| `filters` | compressions that may be undone: `gzip bzip2 xz lzma zstd lz4 compress`, plus `none` (a stream copied as it is, `decompress` only). Others are not even registered with libarchive. Empty: only plain archives can be listed |
| `max_entries` | headers looked at per command (`list`, `read_entry`) |
| `max_entry_bytes` | size of the one entry `read_entry` writes |
| `max_total_bytes` | what is decompressed for one command, in total (decompression bombs); also caps `decompress` |
| `max_path_bytes` | any single path, owner name or link target (default 4096) |

The total is enforced three ways: from the **declared** size of an entry
before libarchive decompresses it to skip or read it, from the bytes
libarchive has actually consumed (`Reader#uncompressed_bytes`), and by the
bytes written to `output`.

## Starting it

As a process of a graph (the recommended way): the process gets the edge to
its client, the handler is built after `cap_enter`, and nothing else is
needed because the service opens nothing:

```crystal
FreeBSD::Sandbox.define do
  talks_to :archive
  process :archive do
    serves FreeBSD::Services::Archive::Api, with: MyArchive
    user "nobody", chroot: "/var/empty"
  end
end

archive = FreeBSD::Sandbox.archive # Api::Client
```

`with:` calls `Handler.new` with no arguments, so a configured service is a
subclass as above. As a standalone daemon on a Unix socket: the privsep
standalone-daemon support serves the same `Api`/`Server` (see
[privsep](../../privsep/README.md)).

The client opens the descriptors:

```crystal
File.open("backup.tar.xz") do |input|
  archive.list(input, 0, 100).entries.each { |entry| puts entry.path }
  input.rewind # the service moved the shared offset
  File.open("out.tar", "w") { |output| archive.decompress(input, output, "xz", UInt64::MAX) }
end
```

## Confinement

**Capsicum capability mode, no privileges.** The process works only on
descriptors it is given, opened before `cap_enter`, so it can open no
path, no socket and start no program. libarchive needs nothing that
capability mode forbids here: all decompressors used are built into
libarchive (the library enables only those, never the ones that fork a helper
program such as `lzop`), and it reads through a callback on the descriptor.
`spec/services/archive_spec.cr` runs `list`, `read_entry` and `decompress` for
xz, zstd, gzip and bzip2 in `Capsicum.sandbox!` and shows that opening a path
(`File.open("/etc/passwd")`) fails there with `File::Error` (`ECAPMODE`).

Descriptors passed to the service may carry reduced rights (`cap_rights_limit`):
`input` needs `read`, `fstat`, `seek` (and `event` for a pipe); `output` needs
`write` (and `seek`, `event`). Set resource limits (`RLIMIT_CPU`,
`RLIMIT_DATA`) in the launcher: the service bounds output and entries, not
CPU time or memory of a single libarchive call.

## Security

Threats, controls and residual risks: [THREAT.md](THREAT.md).
