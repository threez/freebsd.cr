# Prints what pf is doing: status, the rules of an anchor (or the main
# rule set) with counters, its tables and the state table. Must run as root.
#
#   crystal run examples/pf/show.cr -- [anchor]
require "../../src/freebsd/pf"

anchor = ARGV[0]? || ""
status = FreeBSD::PF.status
puts "pf is #{status.running ? "enabled" : "disabled"} since #{status.since}, #{status.states} states"

puts "\nrules#{anchor.empty? ? "" : " of #{anchor}"}:"
FreeBSD::PF.rules(anchor).each do |rule|
  puts "  #{rule}"
  puts "    [ evaluations #{rule.evaluations}  packets #{rule.packets.sum}  bytes #{rule.bytes.sum}  states #{rule.states_current} ]"
end

FreeBSD::PF::Table.all(anchor).each do |table|
  puts "\n#{table} (#{table.size} entries)"
  table.addresses.first(10).each { |address| puts "  #{address}" }
end

puts "\nstates:"
FreeBSD::PF.states.first(20).each { |state| puts "  #{state}" }
FreeBSD::PF.anchor_paths(anchor).each { |path| puts "anchor #{path}" }
