# FreeBSD::Fstab

Read, edit and write [fstab(5)] files (`/etc/fstab` or any other) the way
[getfsent(3)] understands them: typed entries, and a writer that keeps
comments, blank lines and untouched entries byte for byte.

```crystal
require "freebsd/fstab"
```

> **Platform:** pure Crystal, no libc calls; it parses on any platform.
> Writing `/etc/fstab` needs root.

## Quick start

```crystal
table = FreeBSD::Fstab.read                  # /etc/fstab
table.find_file("/").try &.spec              # getfsfile(3)
table.find_spec("/dev/ada0p3").try &.swap?   # getfsspec(3)
table.mountable                              # what `mount -a` would mount

tmp = table.find_file("/tmp").not_nil!
tmp.set_option("size", "2g")                 # rw,size=2g,mode=1777
table.set(FreeBSD::Fstab::Entry.new("tmpfs", "/var/tmp", "tmpfs", "rw,size=1g"))
table.delete("/old")
table.write                                  # atomic, only if the text changed
```

## Entries

`Entry` is `struct fstab`: `spec`, `file`, `vfstype`, `options` (a list;
`mntops` is the comma joined text), `freq` and `passno`. `kind` is the
`fs_type` (`Kind::RW`, `RQ`, `RO`, `SW` or `XX`, the first of those in the
options). Helpers: `option?("noauto")`, `option("size")`, `set_option`,
`delete_option`, `swap?`, `read_only?`, `noauto?`, `late?`, `network?` and
`mountable?`.

`spec` and `file` are vis(3) encoded in the file, so a mount point can hold
spaces (`/mnt/my\040disk`). They are decoded when read and encoded when
written (`FreeBSD::Fstab::Vis`).

## Parsing rules

The rules are those of getfsent(3), checked against it in the specs:

- blank lines and lines starting with `#` are skipped; a `#` after the
  fields starts a comment;
- fields are separated by blanks and tabs; the dump and pass fields are
  optional and read like `atoi(3)` (`x` is 0);
- a line with fewer than four fields, or without `rw`, `rq`, `ro`, `sw` or
  `xx` in the options, is rejected. getfsent(3) warns and skips it; here
  it is kept for the writer and listed in `Table#rejected`, or raises
  `ParseError` with `strict: true`.

Unlike getfsent(3), `xx` entries are returned (`kind` is `XX`);
`mountable?` excludes them.

## Writing

`Table#to_s` and `Table#write` keep every line as it was, except entries
you changed or added: those are written tab separated
(`spec  file  vfstype  options  freq  passno`). `set(entry)` replaces the
entry with the same mount point in place (swap entries, which all use
`none`, are matched by spec) and appends otherwise; `delete(file)` removes
it. An entry whose `vfstype` or an option holds a blank, `#`, `,` (options), a
control byte or a newline raises `ArgumentError` when it is written (no line or
field injection); a leading `#` in `spec`/`file` is vis-encoded.
`write(path = nil, mode = nil, follow_symlinks: false)` goes through `FreeBSD::AtomicFile`: a
temporary file renamed over the target, the owner and mode of an existing
file kept, and nothing written when the file already has that text. A
symlink at the target raises `SafeFS::SymlinkError` unless `follow_symlinks: true`.

## Not covered

- Mounting from the table (`mount -a`, `swapon -a`); use `FreeBSD::Mount`
  with an entry's fields.
- `strunvis(3)` escapes beyond octal, `\\`, `\n`, `\t`, `\s` and the C
  letter escapes (`\M-x`, `\^x`).

[fstab(5)]: https://man.freebsd.org/fstab/5
[getfsent(3)]: https://man.freebsd.org/getfsent/3

## Security

Threats considered, the controls in place and the review findings for this module: [THREAT.md](THREAT.md).
