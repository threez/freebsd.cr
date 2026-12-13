# A self-updating blocklist: loads an anchor that blocks a table, then adds
# or removes addresses and kills their states (like sshguard or fail2ban
# would). The main rule set must call the anchor (anchor "blocklist/*" or
# anchor "blocklist" in pf.conf). Must run as root.
#
#   crystal run examples/pf/blocklist.cr -- add 192.0.2.7
#   crystal run examples/pf/blocklist.cr -- remove 192.0.2.7
#   crystal run examples/pf/blocklist.cr -- list
require "../../src/freebsd/pf"

ANCHOR = "blocklist"

unless FreeBSD::PF::Table.exists?("blocked", anchor: ANCHOR)
  FreeBSD::PF.load(anchor: ANCHOR) do
    table "blocked", persist: true
    block :in, quick: true, from: "<blocked>", label: "blocklist"
  end
end
table = FreeBSD::PF::Table.find("blocked", anchor: ANCHOR)

case ARGV[0]?
when "add"
  ARGV[1..].each do |address|
    table.add(address)
    killed = FreeBSD::PF.kill_states(from: address)
    puts "blocked #{address} (#{killed} states killed)"
  end
when "remove"
  puts "unblocked #{table.delete(ARGV[1..])} addresses"
when "list"
  table.addresses.each { |address| puts address }
  stats = table.stats
  puts "#{stats.count} entries, #{stats.matches} packets matched"
else
  abort "usage: blocklist add|remove ADDRESS… | list"
end
