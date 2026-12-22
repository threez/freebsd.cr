# A netgraph switch for vnet jails, like jng(8): a bridge on a NIC with
# one eiface per jail, moved into the jail. Must run as root; the jails
# must exist with `vnet`.
#
#   crystal run -D without_mt examples/netgraph/jail_switch.cr -- em0 web db
require "../../src/freebsd/netgraph/all"
require "../../src/freebsd/jail/all"

uplink = ARGV[0]? || abort "usage: jail_switch <nic> <jail>…"
jails = ARGV[1..]

switch = FreeBSD::Netgraph::Bridge.find("jailswitch") ||
         FreeBSD::Netgraph::Bridge.create("jailswitch") { uplink uplink }
jails.each do |name|
  jail = FreeBSD::Jail.find(name) || abort "no jail #{name}"
  ifname = switch.add_eiface("ng_#{name}")
  FreeBSD::Net.interface(ifname).move_to(jail)
  puts "#{ifname} -> jail #{name} (#{switch.path})"
end
puts "links: #{switch.links.map { |hook| "#{hook.name}=#{hook.peer.type}" }.join(", ")}"
