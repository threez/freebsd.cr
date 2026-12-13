# Prints a subtree like `sysctl -d` and `sysctl` together, and a few
# decoded structs (works without root).
#
#   crystal run examples/sysctl/sysctl.cr -- kern.ipc
require "../../src/freebsd/sysctl"

prefix = ARGV[0]? || "kern.ipc"

FreeBSD::Sysctl.each(prefix) do |oid|
  value = oid.value?
  text = case value
         when Bytes then "<#{oid.struct_name || "opaque"}, #{value.size} bytes>"
         when Array then value.join(' ')
         when nil   then "<unreadable>"
         else            value.to_s
         end
  flags = oid.writable? ? "rw" : "ro"
  flags += ",tunable" if oid.tunable?
  puts "#{oid.name}: #{text}  [#{oid.kind.to_s.downcase} #{flags}]"
  oid.description.try { |description| puts "    #{description}" }
end

puts
puts "booted:   #{FreeBSD::Sysctl.time("kern.boottime")}"
puts "load:     #{FreeBSD::Sysctl.loadavg.map(&.round(2)).join(", ")}"
puts "clock:    #{FreeBSD::Sysctl.clockinfo.hz} Hz"
