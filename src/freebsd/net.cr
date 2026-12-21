# Entry point for network interface management: create and destroy cloned
# interfaces (bridges, taps, epairs, vlans, …), configure them, manage
# addresses and bridge members, and move interfaces into vnet jails.
#
# FreeBSD installs no library for this (libifconfig is internal to
# ifconfig(8)), so it talks to the kernel like ifconfig does: rtnetlink
# (NETLINK_ROUTE) for links and addresses, ioctls for renames, vnet moves
# and bridge members.
#
# ```
# require "freebsd/net"
#
# tap = FreeBSD::Net.create(:tap) { up }
# bridge = FreeBSD::Net.create(:bridge) do
#   name "vmswitch"
#   member tap
#   address "192.0.2.1/24"
#   up
# end
# bridge.members # => ["tap0"]
# ```
#
# Changing interfaces needs root; listing works for everyone.
module FreeBSD::Net
  # True when running on a platform with these interfaces (FreeBSD).
  SUPPORTED = {{ flag?(:freebsd) }}
end

require "./sysctl"
require "./kld"
require "./netlink"
require "./net/errors"
require "./net/lib_net"
require "./net/address"
require "./net/interface"
require "./net/spec"
require "./net/bridge"
require "./net/bridge_vlan"
require "./net/route"
require "./net/neighbor"
require "./net/nexthop_object"
require "./net/monitor"
require "./net/vnet"
require "./net/wireguard"
require "./net/vxlan"
require "./net/group"
require "./net/pfsync"
require "./net/ovpn"
