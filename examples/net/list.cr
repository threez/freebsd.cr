# Lists interfaces with their state and addresses (works without root).
#
#   crystal run examples/net/list.cr
require "../../src/freebsd/net"

addresses = FreeBSD::Net.addresses
FreeBSD::Net.interfaces.each do |iface|
  state = iface.up? ? "up" : "down"
  printf "%-12s %-8s %-5s mtu %-6d %s\n", iface.name, iface.kind, state, iface.mtu, iface.mac
  (addresses[iface.index]? || [] of FreeBSD::Net::IPAddress).each { |address| puts "             #{address}" }
end
