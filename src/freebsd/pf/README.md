# FreeBSD::PF

Control pf, the packet filter, from Crystal: load rules with a
pf.conf-like DSL, read them back with their counters, manage tables, and
inspect or kill states.

```crystal
require "freebsd/pf"
```

> **Platform:** FreeBSD only (`FreeBSD::PF::SUPPORTED`). pf.ko must be
> loaded (`FreeBSD::PF.available?`), and everything else needs root:
> `/dev/pf` is only open to root.

FreeBSD has no public pf library: libpfctl is built into pfctl(8) and not
installed. So these bindings talk to the kernel the way pfctl does. They use
the `/dev/pf` ioctls (with nvlists where the kernel takes them), and the
"pfctl" netlink family for the state table. The structs they mirror are
checked against the system headers by `spec/pf/layout_spec.cr`.

## Quick start

```crystal
require "freebsd/pf"

FreeBSD::PF.load(anchor: "myapp") do
  table "abusers", persist: true
  block :in, quick: true, from: "<abusers>"
  pass :in, proto: :tcp, to: "(em0)", port: [80, 443]
  pass :in, proto: :tcp, port: 22 do
    max_src_conn 10
    max_src_conn_rate "15/5"
    overload "<abusers>", flush: :global
  end
end

FreeBSD::PF::Table.find("abusers", anchor: "myapp").add("192.0.2.7")
FreeBSD::PF.rules("myapp").each { |rule| puts rule }
# block drop in quick from <abusers> to any
# pass in proto tcp from any to (em0) port = http flags S/SA keep state
# …
```

The main rule set has to call the anchor, for example with
`anchor "myapp/*"` in `/etc/pf.conf`. Rules in an anchor nobody calls are
loaded but never evaluated.

## The rule DSL

`FreeBSD::PF.load(anchor:) { … }` replaces all rules of an anchor, and the
tables the block defines, in one transaction, like `pfctl -a anchor -f`. If
the kernel refuses one rule, nothing changes. `FreeBSD::PF.ruleset { … }`
builds the same `Definition` without loading it. `PF.load(definition,
anchor:)` loads one built earlier.

Each pf.conf statement is a method:

| pf.conf | DSL |
|---|---|
| `pass in quick on em0 inet proto tcp from 10.0.0.0/8 to any port 22` | `pass :in, quick: true, on: "em0", proto: :tcp, from: "10.0.0.0/8", port: 22` |
| `block return in log on ! em1 from <bad>` | `block :in, policy: :return, log: true, on: "!em1", from: "<bad>"` |
| `match in all tag WEB` | `match :in, tag: "WEB"` |
| `nat on em0 from 10/8 to any -> (em0)` | `nat on: "em0", from: "10.0.0.0/8", nat_to: "(em0)"` |
| `rdr on em0 proto tcp to 192.0.2.1 port 80 -> 10.0.0.5 port 8080` | `rdr on: "em0", proto: :tcp, to: "192.0.2.1", port: 80, rdr_to: "10.0.0.5", rdr_port: 8080` |
| `binat on em0 from 10.0.0.7 to any -> 192.0.2.7` | `binat on: "em0", from: "10.0.0.7", binat_to: "192.0.2.7"` |
| `no nat on em0 from 10.9.9.9` | `no_nat on: "em0", from: "10.9.9.9"` |
| `pass out on em0 inet from 10/8 nat-to 192.0.2.1` | `pass :out, on: "em0", family: :inet, from: "10.0.0.0/8", nat_to: "192.0.2.1"` |
| `pass in on em0 proto tcp to 192.0.2.1 port 80 rdr-to 10.0.0.5 port 8080` | `pass :in, on: "em0", proto: :tcp, to: "192.0.2.1", port: 80, rdr_to: "10.0.0.5", rdr_port: 8080` |
| `pass in on em0 inet6 to 64:ff9b::/96 af-to inet from 192.0.2.1` | `pass :in, on: "em0", family: :inet6, to: "64:ff9b::/96", af_to: {:inet, "192.0.2.1"}` |
| `pass on em0 from 10.0.0.7 binat-to 192.0.2.7` | `pass on: "em0", from: "10.0.0.7", binat_to: "192.0.2.7"` |
| `ether block in on bridge0 proto 0x0806 from 02:00:00:00:00:01` | `ether :block, :in, on: "bridge0", proto: :arp, from: "02:00:00:00:00:01"` |
| `anchor "web/*" in on em0` | `anchor "web/*", :in, on: "em0"` |
| `anchor "inline" { … }` | `anchor("inline") { … }` |
| `nat-anchor` / `rdr-anchor` / `binat-anchor "x"` | `nat_anchor "x"` / `rdr_anchor` / `binat_anchor` |
| `table <bad> persist { 192.0.2.0/24 !192.0.2.1 }` | `table "bad", ["192.0.2.0/24", "!192.0.2.1"], persist: true` |

Options work as keywords or in a block (`pass(:in) { proto :tcp; port 22 }`).
Lists expand into one kernel rule per combination, as pfctl expands
`{ … }`: `on: ["em0", "em1"]`, `proto: [:tcp, :udp]`, `from: [...]`,
`port: [80, 443]`. Combinations whose addresses have different families are
skipped, as pfctl skips them.

- **Addresses:** `"any"`, `"192.0.2.1"`, `"10.0.0.0/8"`, `"2001:db8::/32"`,
  `"10.0.0.1 - 10.0.0.9"`, `"<table>"`, `"(em0)"`, `"(em0:network)"`,
  `"(em0:0)"`, `:no_route`, `:urpf_failed`. Prefix with `!` to negate.
  Interface names without parentheses and host names are refused. pfctl
  resolves those once at load time, which is better done explicitly
  (`Socket::Addrinfo`).
- **Ports:** `22`, `"ssh"`, `"1024:65535"`, `1024..65535`, `"> 1023"`,
  `"!= 80"`, `"1 >< 1024"`, `"1 <> 1024"`. Use `port:` for the destination
  port and `from_port:` for the source port.
- **Filter options:**
  - `direction` (positional `:in` / `:out`), `quick`, `log` (`true`, `:all`,
    `to: 1`), `on`, `family` (`:inet` / `:inet6`), `proto`
  - `flags` (`"S/SA"`, `:any`), `state` (`true`, `false`, `:modulate`,
    `:synproxy`)
  - limits: `max_states`, `max_src_states`, `max_src_nodes`, `max_src_conn`,
    `max_src_conn_rate`, `overload` (with `flush: true` or `:global`)
  - state options: `source_track`, `sloppy`, `if_bound`, `no_sync`,
    `timeout name, seconds`
  - `label`, `tag`, `tagged` (`"!name"` negates), `prio`, `set_prio`
    (`3` or `{1, 6}`), `rtable`, `probability` (percent), `allow_opts`
  - `dnpipe` / `dnqueue`: a dummynet pipe or queue (`1`, or `{1, 2}` with
    a second one for the replies; see `FreeBSD::Dummynet`)
  - `policy` (`:drop`, `:return`, `:return_rst`, `:return_icmp`), and
    `route_to` / `reply_to` / `dup_to` (one `"(em1 192.0.2.1)"` target; a
    rule without `family` takes the target's)
- **Translation options:** `nat_to` / `rdr_to` / `binat_to` (one address or
  a list), `nat_port` / `rdr_port`, `static_port`, `pool`
  (`:round_robin`, `:random`, `:source_hash`, `:bitmask`), `sticky_address`,
  `pass` (`nat pass`). On `pass` and `match` rules, `nat_to` and `rdr_to`
  are FreeBSD 15's `nat-to` / `rdr-to`; `af_to: {:inet, from, to}`
  translates between IPv6 and IPv4 (NAT64 / NAT46, `pass in` only).
  `binat_to` there is `binat-to`: one `from` address (or network) and one target
  of the same size, no direction; it makes an outgoing `nat-to` and an incoming
  `rdr-to` rule, as pfctl does. A network is mapped address by address
  (`bitmask`).

The defaults are pfctl's:

- A `pass` keeps state and checks the TCP flags `S/SA`.
- A `block` drops.
- A rule without a direction applies to both directions.
- `nat` picks source ports from 50001:65535.
- A list of targets, or a table or interface target, uses round-robin.
- `max_states` sets the adaptive timeouts.
- The per-source limits turn on source tracking.

What pfctl refuses is refused too, before anything reaches the kernel: a
port without tcp/udp, flags on non-TCP rules, translation rules with a
direction, routing without a direction, and so on. All problems of a
rule set are raised at once as one `RuleError`, whose `#problems` lists
them.

## Ethernet rules

pf filters Ethernet frames before the IP rules (`ether` rules, also on
bridges). They are loaded with the rest of an anchor and read back with
`PF.ether_rules`:

```crystal
FreeBSD::PF.load(anchor: "l2") do
  ether :block, :in, quick: true, on: "bridge0", proto: :arp, from: "! 02:00:00:00:00:01"
  ether :pass, :out, proto: :ip, l3_to: "192.0.2.0/24", tag: "L2"     # l3: IP addresses of the frame
  ether :match, to: "02:00:00:00:00:00/24", tagged: "!L2"
  ether :pass, :in, on: "em0", bridge_to: "em1"                        # bridge-to
end
FreeBSD::PF.ether_rules("l2")       # pfctl -a l2 -se, with counters
```

Options: `on`, `quick`, `proto` (an EtherType, `:ip`, `:ip6`, `:arp`),
`from`/`to` (MAC addresses, with `/bits` or `&mask`, `!` negates),
`l3_from`/`l3_to` (hosts, networks or tables), `tag`, `tagged`, `label`,
`bridge_to`, `ridentifier`, `dnpipe` / `dnqueue` (a dummynet pipe or
queue number).

Ethernet rules have anchors of their own: `ether_anchor "guests/*", :in, on:
"bridge0"` evaluates the Ethernet rules of the anchors below `guests`, and
`ether_anchor("arp", proto: :arp) { ether :block, … }` takes them inline. The
IP rules of the same anchor are called by `anchor`. `PF.ether_anchors(anchor)`
lists them.

## Calling an anchor from pf.conf

An anchor's rules only count when the main rule set calls it, and the main rule set is
usually the operator's `/etc/pf.conf`:

```crystal
FreeBSD::PF::Conf.ensure_anchor("myapp")   # => true when it added something
```

adds the missing `nat-anchor`, `rdr-anchor`, `binat-anchor` and `anchor` lines (choose others
with `calls`), has `pfctl -n` check the result, replaces the file atomically and loads it with
`pfctl -f`. If loading fails, the old text is put back. Lines are only added, where pf.conf's order allows them:
translation anchors after the last translation rule, the filter anchor at the end. A call through a wildcard
(`anchor "*"`) counts; calls in an included file or through a macro are not seen.
`PF::Conf.new(text).missing("myapp")` and `#with_anchor` do the same on text, without root.
This is the one part of the module that runs pfctl(8).

## Reading rules

```crystal
FreeBSD::PF.rules("myapp")                  # every rule set, in evaluation order
FreeBSD::PF.rules("myapp", ruleset: :nat)   # one rule set (:scrub, :filter, :nat, :binat, :rdr)
rule = FreeBSD::PF.rules("myapp").first
rule.to_s           # => "block drop in quick from <abusers> to any" (pfctl -sr)
rule.evaluations; rule.packets; rule.bytes; rule.states_current
FreeBSD::PF.rules("myapp", clear_counters: true)
FreeBSD::PF.anchors("myapp")                # child anchors
FreeBSD::PF.anchor_paths                    # every anchor, recursively
FreeBSD::PF.flush("myapp", tables: true)    # remove the anchor's rules (and tables)
FreeBSD::PF.flush("", main: true)           # the whole firewall: needs main: true
```

Anchor names are checked before anything reaches the kernel: no NUL, no
empty, `.` or `..` component, no leading `/`. `PF.flush` requires an anchor
and refuses `""` (the main rule set) unless you pass `main: true`. NUL bytes
in interface, table, tag, label and anchor names are refused too (the kernel
would read only up to the NUL).

There is no long-lived `/dev/pf` descriptor: each operation opens the device
(`O_CLOEXEC`) and closes it again, so a privilege drop or a forked worker
never inherits a way to change the firewall. `PF.close` is kept as a no-op.
`PF.with_device { ... }` keeps one descriptor open for a batch of calls (a
`PF.load` transaction always does) and closes it when the block ends. An
open/close pair costs a few microseconds per call. Do all pf work before
`Capsicum.enter` (the device cannot be opened in capability mode). If a transaction fails and its rollback fails
too, the raised error carries `rollback_errno`.

`Rule#to_s` prints a rule exactly like `pfctl -sr` / `-sn`, and the specs
check this against pfctl. One difference: `to_s` includes per-rule
timeouts (also the adaptive and src.track ones pfctl derives), which the
kernel keeps but pfctl 15.1 does not print. Two rules are `==` when they would make the same
kernel rule.

Pool addresses (nat/rdr/binat targets and `route-to` / `reply-to` /
`dup-to` targets) are read through pf's netlink family, which can select
the pool; the ioctls only report the redirection pool.

A routing rule takes one target. The ioctl interface rules are loaded
through cannot set the route pool's options, so a list of targets could
not be spread round-robin the way pfctl does it.

## Tables

```crystal
table = FreeBSD::PF::Table.create("blocklist", ["192.0.2.1"], anchor: "myapp")
table.add("198.51.100.0/24", "!198.51.100.7")   # => 2 (new entries)
table.delete("192.0.2.1")                        # => 1
table.includes?("198.51.100.20")                 # => true (longest prefix match)
table.replace(["203.0.113.0/24"])                # => {added, deleted, changed}
table.addresses                                  # => [TableAddress …]
table.stats                                      # TableStats: count, matches, counters, references
table.const = true; table.persist = false
table.clear; table.destroy
FreeBSD::PF::Table.all("myapp"); FreeBSD::PF::Table.all(all: true)
```

`Table.create` makes the table persistent by default, like
`pfctl -T add`. A table that no rule refers to and that does not persist
disappears.

## States

```crystal
FreeBSD::PF.states                            # the state table
FreeBSD::PF.states(proto: :tcp, address: "192.0.2.0/24")
FreeBSD::PF.states(interface: "all")           # floating states (the default)
state = FreeBSD::PF.states.first
state.source; state.destination               # Endpoint (ip, port)
state.state_names                             # => "ESTABLISHED:ESTABLISHED"
state.packets; state.bytes; state.age; state.expires_in; state.rule
state.kill
FreeBSD::PF.kill_states(from: "192.0.2.7")    # => number killed (pfctl -k)
FreeBSD::PF.kill_states(to: "10.0.0.5", proto: :tcp, port: 22, both_directions: true)
FreeBSD::PF.kill_states(label: "ssh")
FreeBSD::PF.clear_states(interface: "em0")    # pfctl -F states
```

Source tracking nodes (`max-src-*` limits, sticky addresses, route-to
pools) are listed and removed like the states:

```crystal
FreeBSD::PF.source_nodes             # pfctl -sS
node = FreeBSD::PF.source_nodes.first
node.address; node.mapped_address; node.kind; node.states; node.connections; node.rule
FreeBSD::PF.kill_source_nodes("192.0.2.7")    # pfctl -K 192.0.2.7
FreeBSD::PF.clear_source_nodes                # pfctl -F Sources
```

States float by default (`set state-policy floating`): their interface is
`all`, and `interface:` filters on that name. States of `if-bound` rules
belong to their interface.

## Status and settings

```crystal
FreeBSD::PF.enable                 # => false if it was already running (pfctl -e)
FreeBSD::PF.disable                # pfctl -d
FreeBSD::PF.status                 # running, since, states, counters (pfctl -si)
FreeBSD::PF.timeout("tcp.established"); FreeBSD::PF.set_timeout("tcp.established", 7200)
FreeBSD::PF.set_reassemble(true)               # set reassemble yes (no_df: true: also packets with DF)
FreeBSD::PF.reassemble?; FreeBSD::PF.reassemble_no_df?
FreeBSD::PF.limit("states"); FreeBSD::PF.set_limit(:states, 200_000)
FreeBSD::PF.interfaces             # with skip flags (pfctl -sI)
FreeBSD::PF.skip("lo0")            # set skip on lo0
FreeBSD::PF.debug = :misc; FreeBSD::PF.status_interface = "em0"
FreeBSD::PF.clear_status; FreeBSD::PF.clear_rule_counters; FreeBSD::PF.clear_source_nodes
```

## Errors

All errors are `FreeBSD::PF::Error`, with the failing `op` (for example
`"PFNL_CMD_ADDRULE"`) and the kernel's `errno`:

| Class | When |
|---|---|
| `RuleError` (an `InvalidError`) | the DSL refused rules; `#problems` lists them |
| `NotFoundError` | no such anchor, table or state |
| `ExistsError` | it already exists |
| `PermissionError` | not root |
| `BusyError` | a concurrent change made a transaction ticket stale, or a limit is below current usage |
| `InvalidError` | the kernel refused a value |
| `SystemError` | anything else, including pf.ko not loaded |

## Not covered

ALTQ queues (the GENERIC kernel has no ALTQ; use dummynet), `scrub` rules,
`divert-to`, OS fingerprints, `user`/`group`, `icmp-type`, and pfsync.

Rules are loaded and read through pf's netlink interface
(`PFNL_CMD_ADDRULE`, `PFNL_CMD_GETRULE`), the only one in 15.1 that
carries every pool of a rule and `af-to`.

## Security

Threats considered, the controls in place and the review findings for this module: [THREAT.md](THREAT.md).
