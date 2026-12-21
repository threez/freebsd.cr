# FreeBSD::Kenv

The kernel environment (kenv(2)): loader tunables and hints such as
`kern.maxfiles`, `hw.model` or `vfs.root.mountfrom`, like kenv(1), plus a
small editor for `loader.conf` style files.

```crystal
require "freebsd/kenv"
```

> **Platform:** FreeBSD. On other platforms the shard compiles, and every
> kernel call raises `FreeBSD::Kenv::UnsupportedPlatformError`
> (`LoaderConf` works everywhere, it only edits text). Reading works for
> everyone unless `security.bsd.unprivileged_kenv_read` is 0; changing
> needs root on the host (a jail root gets `PermissionError`).

## Reading

```crystal
FreeBSD::Kenv["kernel"]                 # => "kernel"
FreeBSD::Kenv.get?("hw.ata.ata_dma")    # => nil when not set
FreeBSD::Kenv.get("nope")               # raises NotFoundError
FreeBSD::Kenv.has?("smbios.bios.vendor")

FreeBSD::Kenv.all                       # => Hash(String, String), like `kenv`
FreeBSD::Kenv.dump(FreeBSD::Kenv::Source::Loader)
```

`Source::Dynamic` (default) is the live environment; `Loader` is what the
boot loader passed and `Static` the one from the kernel config. Both of
those are destroyed after boot by default, so they raise `NotFoundError`.

## Writing (root)

```crystal
FreeBSD::Kenv.set("my.tunable", "1")    # running kernel only
FreeBSD::Kenv.unset("my.tunable")       # NotFoundError when missing
```

Names and values are limited to 128 bytes (`InvalidError` before the
call). Setting a variable does not make the kernel re-read it: most
tunables are consumed at boot or driver attach; persist them in
`/boot/loader.conf` for the next boot.

## loader.conf

`LoaderConf` parses and edits `name="value"` files with comments,
keeping every other line as it is:

```crystal
FreeBSD::Kenv::LoaderConf.update("/boot/loader.conf") do |conf|
  conf.set("kern.racct.enable", "1")      # rewrites in place, or appends
  conf.unset("hw.vtnet.csum_disable")
end # => true when the file was written (AtomicFile.write_if_changed)

conf = FreeBSD::Kenv::LoaderConf.read("/boot/loader.conf")
conf["autoboot_delay"]?                  # last assignment wins, as in the loader
conf.to_h
```

Quoted and bare values are understood; `#` comments (also trailing ones)
are skipped. A rewritten line loses its trailing comment; setting the
value a variable already has leaves the line untouched. Values containing
`"` or newlines are rejected (`InvalidError`). Only the file named is
edited: the `loader_conf_files` / `loader.conf.d` include rules are not
evaluated. `read`, `update` and `write` never follow a symlink at the file
(`SafeFS::SymlinkError`; pass `follow_symlinks: true` for a link you trust),
open it once without blocking and accept only a regular file.

## Quirks (FreeBSD 15.2)

- `KENV_DUMP*` with a buffer returns 0, not the number of bytes copied as
  kenv(2) documents; `Kenv.dump` scans the zero-filled buffer (the size
  query with a NULL buffer does return the needed size).
- `KENV_UNSET` maps every failure to ENOENT.
- `kenv(1)` output is `name="value"`; `Kenv.all` returns raw values.

## Errors

`NotFoundError` (ENOENT), `PermissionError` (EPERM), `InvalidError` (bad
name/value, ENAMETOOLONG, EINVAL), `SystemError`; all
`FreeBSD::Kenv::Error` with `op` and `errno`.

## Security

Threats considered, the controls in place and the review findings for this module: [THREAT.md](THREAT.md).
