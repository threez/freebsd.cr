# FreeBSD::Sysctl

Typed access to sysctl(3), the kernel's state and tunables, like
sysctl(8): values decoded by the OID's kind, metadata, writes checked
against the kind, and walking subtrees.

```crystal
require "freebsd/sysctl"
```

> **Platform:** FreeBSD. On other platforms the shard compiles, and every
> call raises `FreeBSD::Sysctl::UnsupportedPlatformError`.

## Reading

```crystal
FreeBSD::Sysctl.get("kern.ostype")        # => "FreeBSD"
FreeBSD::Sysctl.get("hw.ncpu")            # => 8_i64
FreeBSD::Sysctl.get("kern.ipc.somaxconn") # => 128_u64 (an unsigned kind)
FreeBSD::Sysctl.get("kern.cp_time")       # => [1234, 0, 567, 89, 98765] (Array(Int64))
FreeBSD::Sysctl.get("kern.boottime")      # => Bytes (an opaque struct)
FreeBSD::Sysctl.get?("no.such.oid")       # => nil
```

`get` decodes by the OID's kind (`Sysctl::Value`): signed integer kinds
(`int`, `long`, `s8`…`s64`) as `Int64`, unsigned ones as `UInt64`, values
holding several integers as arrays, strings without the trailing NUL, and
opaque OIDs (structs, tables) as raw `Bytes`. A node raises `InvalidError`,
an unknown name `NotFoundError`.

When the type is known, the typed readers check it: `get_i64`, `get_u64`,
`get_string`, `get_bytes` (any OID, raw), each with a `?` form returning
nil for a missing OID.

A few common structs are decoded:

```crystal
FreeBSD::Sysctl.time("kern.boottime")  # => 2026-11-02 21:26:35.704854 UTC (struct timeval)
FreeBSD::Sysctl.clockinfo              # => ClockInfo(hz: 1000, tick: 1000, stathz: 127, profhz: 8128)
FreeBSD::Sysctl.loadavg                # => {0.25, 0.26, 0.27}
```

## Metadata

```crystal
oid = FreeBSD::Sysctl.oid("kern.ipc.somaxconn")
oid.kind        # => Kind::UInt
oid.format      # => "IU" (the kernel's format: "I", "LU", "A", "S,timeval", "IK", …)
oid.flags       # => Flags[Vnet, MPSafe, Skip, WR, RD]
oid.writable?   # also readable?, tunable?, boot_only?, jail_writable?, node?
oid.description # => "Maximum listen socket pending connection accept queue size (compat)"
oid.label       # aggregation label (sysctl -l), usually nil
oid.mib         # => [1, 30, 3]
oid.value       # => 128_u64
FreeBSD::Sysctl.mib("kern.ipc.somaxconn")  # => [1, 30, 3]
FreeBSD::Sysctl.oid([1, 30, 3]).name       # => "kern.ipc.somaxconn"
FreeBSD::Sysctl.exists?("hw.vmm")          # vmm.ko loaded?
```

The metadata comes from the kernel's undocumented `{0,x}` nodes that
sysctl(8) uses: `{0,1}` name, `{0,2}` / `{0,7}` next, `{0,3}` name to
MIB, `{0,4}` kind and format, `{0,5}` description, `{0,6}` label.

## Walking

```crystal
FreeBSD::Sysctl.each("kern.ipc") { |oid| puts "#{oid.name}: #{oid.value?}" }
FreeBSD::Sysctl.list("hw")          # => [OID, …]
FreeBSD::Sysctl.children("kern.ipc") # => ["kern.ipc.maxsockbuf", …, "kern.ipc.tls", …]
FreeBSD::Sysctl.each { |oid| }      # the whole tree, like sysctl -a
```

`each` yields OIDs with values, not nodes (`children` lists both). As in
sysctl(8), OIDs marked `CTLFLAG_SKIP` (e.g. `kern.ipc.somaxconn`) are
shown below a named prefix but left out of the whole tree; `skip: true` /
`false` overrides that. `value?` returns nil for OIDs that cannot be
read (some need root).

## Writing

```crystal
FreeBSD::Sysctl.set("kern.ipc.somaxconn", 1024)
FreeBSD::Sysctl.set("net.inet.ip.forwarding", true)  # 1
FreeBSD::Sysctl.set("kern.domainname", "example.org")
FreeBSD::Sysctl.set("some.opaque.oid", bytes)        # Bytes are written as they are
```

Writes need root (inside a jail, only OIDs the jail may change:
`jail_writable?`). Before writing, `set` checks the OID: a node, a
read-only OID, or a boot-time tunable (`CTLFLAG_RDTUN`, set it in
`/boot/loader.conf`) raise `InvalidError`, as do a string for an integer
kind and integers outside the kind's range (`Kind#range`). String values
are written with a terminating NUL, and a string with a NUL inside raises
`InvalidError`. `set` does not restrict which OIDs it writes (the kernel
enforces root, securelevel and jail rights): a program that takes OID names
from untrusted input must check them against an allowlist.

## Errors

All errors are `FreeBSD::Sysctl::Error` with `op` and `errno`:

| Class | When |
|---|---|
| `NotFoundError` | no such OID (ENOENT) |
| `PermissionError` | not root, or not allowed in this jail |
| `InvalidError` | a node, read-only OID, tunable, wrong kind or out of range |
| `SystemError` | anything else |

## Casper

Inside capability mode sysctl(3) only reads OIDs marked `CTLFLAG_CAPRD`.
Use [`FreeBSD::Casper::Service::Sysctl`](../casper/README.md) there; its
`get_bytes` / `get_string` / `set_bytes` work on names that its limits
allow. The raw bytes it returns can be decoded with the same kinds: for
an OID looked up before entering capability mode,
`FreeBSD::Sysctl.decode(oid, bytes)` gives the typed value.

## Used by

`net` (`Net.fibs`), `cpuset` (`Cpuset.domain_count`), `rctl`
(`kern.racct.*` settings, `kern.hz`), `bhyve` (`Bhyve.available?`) and
`zfs` (the ioctl version check) read and write their sysctls through this
module.

## Security

Threats considered, the controls in place and the review findings for this module: [THREAT.md](THREAT.md).
