# FreeBSD::Jail

Create, inspect, update and remove [jails] from Crystal, on top of
[libjail(3)] from the FreeBSD base system.

```crystal
require "freebsd/jail"
```

> **Platform:** FreeBSD only. `FreeBSD::Jail::SUPPORTED` reports whether
> libjail is available; on other platforms every call raises
> `FreeBSD::Jail::UnsupportedPlatformError`.

Parameters use the names and value syntax of [jail(8)] (`"host.hostname"`,
`"allow.raw_sockets"`, `"ip4.addr"`, …). libjail resolves every name to its
kernel type through the `security.jail.param.*` sysctl tree. A misspelled
name or an unparsable value therefore raises *before* any jail is touched.
Kernel failures carry the kernel's own message from `jail_set(2)`'s `errmsg`.

## Quick start

```crystal
require "freebsd/jail"

web = FreeBSD::Jail.create(
  name: "web",
  path: "/jails/web",
  "host.hostname": "web.example.org",
  "ip4.addr": ["192.0.2.10"],
  "allow.raw_sockets": false,
)                                   # persistent unless persist: false

web.jid                             # => 7
web.hostname                        # => "web.example.org"
web.ip4                             # => ["192.0.2.10"]
web["securelevel"]                  # => "-1"
web.get("persist", "enforce_statfs") # => {"jid" => "7", "persist" => "true", ...}
web.to_h                            # every parameter, like `jls -n`

web.update("host.hostname": "www.example.org", securelevel: 2)

FreeBSD::Jail.find("web")           # => FreeBSD::Jail::Handle?
FreeBSD::Jail.find(7)
FreeBSD::Jail.all.map(&.name)       # => ["web", ...]

web.remove                          # kills the jail's processes
```

## Values

Values are converted to jail(8) syntax with `Jail.param_value`:

| Crystal | Sent as |
| --- | --- |
| `String` | as is |
| `Bool` | `true` / `false`; `false` becomes the `no` form (`nopersist`) |
| `Int` | decimal |
| `Jail::Sys` / `Symbol` | `disable` / `new` / `inherit`, for jailsys params such as `host`, `ip4`, `vnet` |
| `Socket::IPAddress` | its address |
| `Array` / `Enumerable` | comma-separated; an empty list clears the parameter |
| `nil` | no value (sets a bool; removes a `meta.key` / `env.key`) |

Reads return strings in the same syntax. `Handle` adds typed helpers for
the common parameters: `name`, `path`, `hostname`, `parent`, `persist?`,
`dying?`, `ip4` and `ip6`.

Use `Jail::Value` to build a hash with mixed value types:

```crystal
params = {"name" => "db", "path" => "/jails/db", "persist" => true} of String => FreeBSD::Jail::Value
FreeBSD::Jail.create(params)
```

## Parameter catalogue

```crystal
FreeBSD::Jail.params              # => Array(ParamInfo), all params the kernel knows
info = FreeBSD::Jail.describe("ip4.addr")
info.type                         # => ParamInfo::Type::IPv4
info.array?                       # => true
FreeBSD::Jail.describe("path").updatable?  # => false (create-only)
FreeBSD::Jail.describe("parent").settable? # => false (read-only)
```

## Low level

`Jail.set(params, flags)` is `jail_set(2)` with arbitrary `Jail::Flags`
(`Create`, `Update`, `Attach`, `Dying`, and on FreeBSD 15 the descriptor
flags). It returns the jid.

## Errors

All errors inherit from `FreeBSD::Jail::Error` (`#op`, `#errno`, and the
kernel's message):

| Class | When |
| --- | --- |
| `UnknownParamError` | the kernel does not know the parameter name (`#param`) |
| `InvalidParamError` | a bad value or inconsistent parameters (EINVAL) |
| `NotFoundError` | no such jail |
| `ExistsError` | a jail with that name or jid already exists |
| `PermissionError` | not root, or not allowed from inside this jail |
| `ResourceError` | out of jail ids, or `children.max` reached |
| `SystemError` | any other errno |

## Notes

- Creating, updating and removing jails requires root on the host, or in a
  parent jail with `children.max` > 0. Listing and reading parameters
  works unprivileged.
- libjail keeps its last error message in a process-global buffer, so do
  not call into `FreeBSD::Jail` from several threads at once.

[jails]: https://docs.freebsd.org/en/books/handbook/jails/
[libjail(3)]: https://man.freebsd.org/cgi/man.cgi?query=jail&sektion=3
[jail(8)]: https://man.freebsd.org/cgi/man.cgi?query=jail&sektion=8
