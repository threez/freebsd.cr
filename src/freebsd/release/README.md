# FreeBSD::Release

FreeBSD VM images from download.freebsd.org: build the file name and URL,
download (redirects, resume, progress, timeout), verify the checksum while
streaming, and unpack the `.xz` straight into a file or a device. No `fetch`,
`xz` or `dd`.

```crystal
require "freebsd/release"
```

> **Authenticity.** The `CHECKSUM.SHA256` / `CHECKSUM.SHA512` files in
> `VM-IMAGES` are **not signed**. TLS to the mirror is the only authenticity
> check, so verification detects corruption and truncation, not a
> compromised mirror or CDN. Pin the digest yourself (`download(checksum:)`)
> when you need more.

## Image names and URLs

```crystal
include FreeBSD::Release
image = Image.release("15.2", flavor: Flavor::CloudInit)
image.file_name   # "FreeBSD-15.2-RELEASE-amd64-BASIC-CLOUDINIT-ufs.raw.xz"
image.url         # https://download.freebsd.org/releases/VM-IMAGES/15.2-RELEASE/amd64/Latest/FreeBSD-15.2-...
image.checksum_url # .../Latest/CHECKSUM.SHA256

Image.stable("15.2")   # snapshots/VM-IMAGES/15.2-STABLE/...
Image.current("16.0")  # snapshots/VM-IMAGES/16.0-CURRENT/...
Image.new("15.2", "BETA1", arch: Arch::Aarch64, fs: Fs::Zfs, format: DiskFormat::Qcow2)
Image.parse("FreeBSD-15.1-RELEASE-arm64-aarch64-BASIC-CLOUDINIT-ufs.raw.xz")
```

Architectures differ in directory and file tag (`aarch64` / `arm64-aarch64`,
`riscv64` / `riscv-riscv64`). `mirror:` replaces `https://download.freebsd.org`.
`vhd` and `vmdk` formats exist only for the plain flavor, and `BASIC-CLOUDINIT`
only on amd64 and aarch64: the library builds the name, the mirror decides.

## Download and verify

```crystal
progress = Progress.new { |done, total| STDERR.print "\r#{done}/#{total}"; nil }
path = image.download("/var/cache/images", progress: progress)
# fetches CHECKSUM.SHA256, resumes /var/cache/images/<file>.part,
# verifies, returns the path. A verified file already there is reused.
# On a mismatch the file is deleted and ChecksumMismatchError raised.
```

- Redirects are followed (`max_redirects:`, default 8); `timeout:` (default
  30 s) covers connecting and every read, so a stalled mirror raises
  `DownloadError` instead of hanging.
- The data goes to `<file>.part` and is renamed when complete. With
  `resume: true` (default) an existing part is continued with a `Range`
  request; a server that answers 200 restarts the file, 416 with a matching
  `Content-Range` means the part was complete.
- `verify: false` skips the checksum; `checksum:` takes a digest you pinned.
  The CHECKSUM file comes from the same mirror and is unsigned: verification
  catches corruption, not a hostile mirror. Use `https://` mirrors only; an
  `http://` mirror gives no authenticity at all.
- A redirect from `https` to `http` raises `DownloadError`.
- Bodies are capped: CHECKSUM files at 1 MiB, downloads at 16 GiB
  (`max_bytes:`); `deadline:` bounds the total time (`timeout:` is per read).
- The `.part` file is created exclusively with mode 0600 and never through a
  symlink. An existing part is resumed only when it is a regular file owned
  by the current user that nobody else can write; anything else is replaced.
  A 206 whose `Content-Range` does not start at the resume offset is an error.
- The finished file is checksummed through the descriptor it was written
  with, before it is renamed into place. `image.download_file(dir)` returns
  that verified descriptor (read-only); `Image.decompress(fd, destination)`
  unpacks it without opening the name again. The directory is created 0700.
- `image.size` is a HEAD request for the compressed size.

`Http.get`, `Http.get_string`, `Http.content_length` and `Http.download`
are usable on their own.

### Checksums

```crystal
sums = Checksums.parse(File.read("CHECKSUM.SHA256"))  # BSD "SHA256 (file) = hex" (GNU form too)
sums["FreeBSD-15.2-RELEASE-amd64-ufs.raw.xz"].verify(io)   # streamed, 256 KiB blocks
Checksum.of_file(path, Algorithm::Sha512)
```

Snapshot CHECKSUM files list images with a build stamp
(`...-CLOUDINIT-20261217-49986d608cb5-287428-ufs.raw.xz`) while the file in
`Latest/` has none; `Checksums#[]` matches both.

## Unpack

```crystal
image.extract(path, "/dev/zvol/zroot/vm0")   # file or device path (opened "w", fsync'ed)
image.extract(path, io) { |written| ... }    # any IO, block gets bytes written
```

`extract` opens the source without following a symlink (it must be a regular
file) and creates a destination path with mode 0600, also without following a
symlink; `follow_symlinks: true` lifts both. `extract(path, dest, checksum:)`
hashes the opened source and then unpacks that same descriptor, so the file
cannot be swapped between check and use.

The xz stream is decoded by libarchive (`freebsd/archive`) in 256 KiB blocks.
The destination must be at least as large as the raw image (a file, or a
zvol sized for it; grow the file system afterwards, the CLOUDINIT images do
it at first boot). Input that is not xz raises `Archive::ReadError`.

## Specs

Unit specs run offline against a local HTTP server (redirects, resume,
timeouts, verification, extraction). `spec/release/network_spec.cr` talks
to the real mirror and only runs with `FREEBSD_CR_NETWORK=1`; it skips when
the network is unreachable.

## Security

Threats considered, the controls in place and the review findings for this module: [THREAT.md](THREAT.md).
