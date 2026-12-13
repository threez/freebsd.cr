# Builds a switch for bhyve guests: a bridge with an address and one tap
# per guest, the way vm-bhyve sets up a virtual switch. Removes everything
# again with `down`. Must run as root.
#
#   crystal run examples/net/vm_switch.cr -- up 3      # bridge + tap x3
#   crystal run examples/net/vm_switch.cr -- down
require "../../src/freebsd/net"

SWITCH = "vmswitch"

case ARGV[0]?
when "up"
  count = (ARGV[1]? || "1").to_i
  taps = Array.new(count) { FreeBSD::Net.create(:tap) { up } }
  bridge = FreeBSD::Net.create(:bridge) do
    name SWITCH
    description "bhyve switch"
    taps.each { |tap| member tap }
    address "192.168.100.1/24"
    up
  end
  puts "#{bridge}: #{bridge.addresses.join(", ")}, members #{bridge.members.join(", ")}"
when "down"
  bridge = FreeBSD::Net.interface?(SWITCH) || abort "no #{SWITCH}"
  members = bridge.members
  bridge.destroy
  members.each { |name| FreeBSD::Net.interface?(name).try(&.destroy) if name.starts_with?("tap") }
  puts "removed #{SWITCH} and #{members.join(", ")}"
else
  abort "usage: vm_switch up [taps] | down"
end
