# Entry point for pf (packet filter) bindings. FreeBSD ships no pf library
# (libpfctl is internal to pfctl), so this talks to the kernel directly:
# `/dev/pf` ioctls, with nvlists where the kernel takes them, and the
# "pfctl" generic netlink family for the state table.
#
# Provides:
# - `FreeBSD::PF.load` / `.ruleset` — a pf.conf-like DSL (`pass`, `block`,
#   `match`, `nat`, `rdr`, `binat`, `anchor`, `table`) loaded atomically
#   into an anchor, with pfctl's defaults and checks
# - `FreeBSD::PF.rules` / `.anchors` — read rules back, with counters;
#   `Rule#to_s` prints them like `pfctl -sr`
# - `FreeBSD::PF::Table` — create tables, add / delete / replace / test
#   addresses, statistics
# - `FreeBSD::PF.states` / `.kill_states` / `.clear_states` — the state table
# - `FreeBSD::PF.status` / `.enable` / `.disable`, timeouts, limits,
#   interfaces (`skip`)
#
# ```
# require "freebsd/pf"
#
# FreeBSD::PF.load(anchor: "myapp") do
#   table "abusers", persist: true
#   block :in, quick: true, from: "<abusers>"
#   pass :in, proto: :tcp, port: [80, 443]
# end
# FreeBSD::PF::Table.find("abusers", anchor: "myapp").add("192.0.2.7")
# ```
#
# Everything but `available?` needs root (`/dev/pf` is mode 0600).
module FreeBSD::PF
  # True when running on a platform with pf (FreeBSD).
  SUPPORTED = {{ flag?(:freebsd) }}
end

require "socket"
require "./nvlist"
require "./netlink"
require "./safe_fs"
require "./pf/errors"
require "./pf/lib_pf"
require "./pf/device"
require "./pf/address"
require "./pf/dummynet_target"
require "./pf/rule"
require "./pf/format"
require "./pf/table"
require "./pf/dsl"
require "./pf/ruleset"
require "./pf/status"
require "./pf/netlink"
require "./pf/rule_netlink"
require "./pf/source_node"
require "./pf/ether"
require "./pf/state"
require "./pf/conf"
