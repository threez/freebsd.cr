# FreeBSD::MAC

Three policies of the [MAC framework][mac] that sit next to Capsicum and
jails: [mac_bsdextended] (a file system firewall by user and group, what
[ugidfw(8)] manages), [mac_portacl] (who may bind low ports) and
[mac_do] (which credential changes unprivileged users may make with
[mdo(1)], per jail).

```crystal
require "freebsd/mac"
```

> **Platform:** FreeBSD only; elsewhere calls raise
> `FreeBSD::MAC::UnsupportedPlatformError`. Parsing and formatting rules
> works for everyone; reading rules needs the policy module, changing them
> and loading modules needs root.

## Policy modules

`loaded?` and `load` go through `FreeBSD::Kld`, so a policy compiled
into the kernel counts as loaded.

```crystal
FreeBSD::MAC.loaded?(:bsdextended)  # => false
FreeBSD::MAC.load(:bsdextended)     # kldload mac_bsdextended (no-op when loaded)
FreeBSD::MAC.load(:portacl)
FreeBSD::MAC.load(:do)
```

All three can be loaded at runtime, or at boot with
`mac_bsdextended_load="YES"` (and so on) in loader.conf(5). Reading rules
of a policy that is not loaded raises `NotFoundError` ("is the policy
module loaded?").

## mac_bsdextended (ugidfw)

Rules match a **subject** (the process: uid and gid ranges, jail) and an
**object** (the file: owner, group, file system, suid/sgid, owned by the
subject, type) and leave the subject the access in **mode**. They are
parsed and printed by libugidfw, so the text form is exactly ugidfw's:

```crystal
alias BSDE = FreeBSD::MAC::BSDExtended

rule = BSDE::Rule.parse("subject uid 1001:1999 object uid 0 filesys / mode rsx")

rule = BSDE::Rule.build do
  subject uid: 1001..1999, jail: 3      # uid/gid: id, name or range
  object uid: 0, filesys: "/", type: [:regular, :directory], suid: false
  mode :read, :stat, :exec              # or mode "rsx"; mode :none denies all
end
rule.to_s  # => "subject uid 1001:1999 jailid 3 object uid root filesys / ! suid type rd mode rsx"
```

`negate: [:uid, …]` prefixes conditions with `!`, `not: true` writes
ugidfw's leading `not` (which negates every condition of that side);
booleans (`suid`, `sgid`, `uid_of_subject`, `gid_of_subject`) are `true`
for "must" and `false` for "must not". A parsed rule reads back as
`subject_uid`, `subject_gid` (`IdRange` with `negated`), `subject_jail`,
`object_uid`, `object_gid`, `object_fsid`, `suid`, `sgid`,
`uid_of_subject`, `gid_of_subject`, `object_type` and `mode`.

The kernel's numbered rule list:

```crystal
number = BSDE.add(rule)                 # ugidfw add (first free slot)
BSDE.add { subject uid: "nobody"; object gid: 54321; mode :none }
BSDE.set(10, "subject uid 80 object gid 80 mode rs")   # ugidfw set
BSDE.rules                              # => [#<Entry 0 subject …>, …]
BSDE.rule?(10)                          # nil for an empty slot
BSDE.delete(number)                     # ugidfw remove
BSDE.clear
BSDE.count; BSDE.slots
BSDE.enabled?; BSDE.first_match = true; BSDE.logging = true
```

## mac_portacl

Rules allow a uid or gid to bind a TCP or UDP port up to `port_high`
(1023). The kernel's privileged-port check comes first, so set
`net.inet.ip.portrange.reservedhigh=0` for the rules to matter.

```crystal
alias PortACL = FreeBSD::MAC::PortACL

PortACL.rules = PortACL.build do
  allow user: "www", tcp: [80, 443]     # names are resolved to ids here
  allow group: 53, udp: 53, tcp: 53
end
PortACL.rules.map(&.to_s)  # => ["uid:80:tcp:80", "uid:80:tcp:443", "gid:53:tcp:53", "gid:53:udp:53"]
PortACL.rules = "uid:80:tcp:80,gid:53:udp:53"
PortACL.add("uid:80:tcp:8080"); PortACL.delete("uid:80:tcp:8080"); PortACL.clear
PortACL.parse(text); PortACL.format(rules)
PortACL.enabled?; PortACL.port_high = 1023
PortACL.superuser_exempt = true; PortACL.autoport_exempt = true
```

## mac_do

Rules (`from>to`, separated by `;`) say which credentials a process
matching `uid=<id>` or `gid=<id>` may switch to through mdo(1). Target
clauses are `uid=`/`gid=` with an id, `*`/`any` or `.` (current), group
flags `+` (may be supplementary), `!` (must be) and `-` (must not be), or
`any`. Rules are validated here (and again by the kernel):

```crystal
alias MacDo = FreeBSD::MAC::Do

MacDo.rules = MacDo.build do
  allow uid: 1001, to: "uid=0"                       # user 1001 may become root
  allow gid: "wheel", to: ["uid=0", "gid=*", "+gid=*"]
end
MacDo.rules = "uid=1001>uid=0;gid=0>any"
MacDo.rules.first.targets  # => [#<Target uid=0>]
MacDo.clear                # no rules: mac_do allows nothing
MacDo.enabled?; MacDo.print_parse_error = true
```

`security.mac.do.rules` is per jail: inside a jail it is that jail's list.
Jail specs set a jail's rules at creation (see
[`freebsd/jail`](../jail/README.md)):

```crystal
FreeBSD::Jail.create "build" do
  path "/jails/build"
  mac_do "uid=1001>uid=0"                     # mac.do.rules (mac.do=new)
  # mac_do :inherit                           # or the parent's rules
end
```

## Errors

All errors are `FreeBSD::MAC::Error` with `op` and `errno`:
`PermissionError` (not root), `NotFoundError` (no such rule, or the module
is not loaded), `InvalidError` (a rule the parser or the kernel refuses)
and `SystemError`.

## Not covered

The labeled policies (mac_biba, mac_mls, mac_lomac, mac_partition) and
mac(3) labels on files and processes; mac_ifoff, mac_seeotheruids and
mac_ntpd only have sysctls.

[mac]: https://man.freebsd.org/cgi/man.cgi?query=mac&sektion=4
[mac_bsdextended]: https://man.freebsd.org/cgi/man.cgi?query=mac_bsdextended&sektion=4
[ugidfw(8)]: https://man.freebsd.org/cgi/man.cgi?query=ugidfw&sektion=8
[mac_portacl]: https://man.freebsd.org/cgi/man.cgi?query=mac_portacl&sektion=4
[mac_do]: https://man.freebsd.org/cgi/man.cgi?query=mac_do&sektion=4
[mdo(1)]: https://man.freebsd.org/cgi/man.cgi?query=mdo&sektion=1

## Security

Threats considered, the controls in place and the review findings for this module: [THREAT.md](THREAT.md).
