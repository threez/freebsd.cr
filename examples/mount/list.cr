# Lists mounted filesystems with their usage, like `df -h` plus flags.
#
#   crystal run examples/mount/list.cr
require "../../src/freebsd/mount"

FreeBSD::Mount.all.each do |mount|
  size = mount.total_bytes.zero? ? "-" : mount.total_bytes.humanize_bytes
  flags = mount.flags.none? ? "" : mount.flags.to_s.sub("FreeBSD::Mount::Flags", "")
  puts "#{mount.path.ljust(30)} #{mount.type.ljust(10)} #{size.rjust(10)}  #{mount.from} #{flags}"
end
