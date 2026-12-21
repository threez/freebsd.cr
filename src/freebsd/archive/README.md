# FreeBSD::Archive

libarchive(3) from the FreeBSD base system: read tar, cpio, zip, 7z, ISO
9660 and more from any `IO`, through xz, zstd, gzip, bzip2 or none, and write
archives (in particular ISO 9660 with Rock Ridge) to any `IO`. No `tar`,
`xz` or `makefs` process.

```crystal
require "freebsd/archive"
```

> **Platform:** FreeBSD (links `-larchive`). On other platforms the shard
> compiles and every call raises `FreeBSD::Archive::UnsupportedPlatformError`.

## Reading

```crystal
File.open("base.txz") do |file|
  FreeBSD::Archive::Reader.open(file) do |archive|
    archive.each_entry do |entry|          # or: while entry = archive.next_entry
      puts "#{entry.path} #{entry.type} #{entry.size}"
      content = archive.gets_to_end if entry.file?  # the reader is an IO
    end
    archive.format_name   # "POSIX pax interchange format"
    archive.filter_names  # ["xz"]
  end
end
```

`Entry` is a copy (path, type, size, permission bits, mtime, uid/gid,
uname/gname, symlink target). Unread data is skipped on `next_entry`.
Formats and compressions are auto-detected; the data is streamed in 64 KiB
blocks. The compressions are the ones built into libarchive (gzip, bzip2, xz,
lzma, zstd, lz4, compress); the filters that run `lrzip`, `grzip` or `lzop`
through `PATH` are not enabled, because the input may be untrusted.

Entry fields are exactly what the archive says: `path` can be absolute or
contain `..`, `symlink_target` can point anywhere and `mode` keeps the
setuid/setgid/sticky bits. Nothing here extracts to disk; a consumer that
does must sanitise them. An out-of-range `mtime` is clamped to years 1..9999.

### Decompressing a single stream

`Reader.decompress(io)` treats the input as one compressed (or plain)
stream and returns an `IO` of the decompressed bytes, `xz -dc` without the
process:

```crystal
File.open("FreeBSD-15.2-RELEASE-amd64-BASIC-CLOUDINIT-ufs.raw.xz") do |file|
  FreeBSD::Archive::Reader.decompress(file) do |raw|
    File.open("/dev/zvol/zroot/vm0", "w") { |device| IO.copy(raw, device) }
  end
end
```

## Writing

```crystal
FreeBSD::Archive::Writer.open(io, FreeBSD::Archive::Format::Tar,
  compression: FreeBSD::Archive::Compression::Zstd) do |tar|
  tar.add_directory("etc")
  tar.add_file("etc/motd", "hello\n", mode: 0o644)
  tar.add_file("disk.img", File.size("disk.img"), File.open("disk.img")) # streamed
  tar.add_symlink("etc/link", "motd")
end
```

Formats: `Iso9660`, `Tar` (pax restricted), `Ustar`, `Cpio`, `Zip`.
Compressions: `None`, `Gzip`, `Bzip2`, `Xz`, `Zstd`. The block returning
finishes the archive; without a block call `#close`. The sink IO is not
closed.

### ISO 9660

```crystal
FreeBSD::Archive::Writer.iso9660(io, volume_id: "cidata") do |iso|
  iso.add_file("meta-data", "instance-id: x\n")
  iso.add_file("user-data", "#cloud-config\n")
end
```

Rock Ridge is on (POSIX names, so lower-case `meta-data` survives; modes,
symlinks), Joliet is off (`joliet: true`). `volume_id` is limited to 32
bytes and stored upper-case in the primary volume descriptor (`CIDATA`).
Extra libarchive options go in `options:` (`"iso9660:iso-level=3"`, see
archive_write_set_options(3)).

## Quirks

- The ISO 9660 writer buffers the image in a temporary file (`TMPDIR`,
  /var/tmp or /tmp) until `close`, then writes it to the IO.
- Every regular file in an ISO image is stored read-only (0o444) whatever
  the mode given; the image is not a place for secrets.
- Directories of file paths are created implicitly; the image also holds
  the root directory entry `.` when read back.
- Tar output is written without zero padding of the last block
  (`archive_write_set_bytes_in_last_block(1)`); padded zstd streams read
  back as "truncated".
- Callbacks run Crystal code from C: an exception in the source/sink IO is
  caught, reported to libarchive and re-raised as `ReadError` / `WriteError`
  with the original as `cause`.

## Errors

`Archive::Error` is the base; `ReadError`, `WriteError`, `OptionError`
(unknown or invalid writer option), `UnsupportedPlatformError`.

## Security

Threats considered, the controls in place and the review findings for this module: [THREAT.md](THREAT.md).
