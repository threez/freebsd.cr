# Lists your processes like `ps -o pid,state,rss,time,command`, then this
# program's open descriptors and largest mappings like `procstat -f` and
# `procstat -v` (works without root).
#
#   crystal run examples/procstat/top.cr
require "../../src/freebsd/procstat"

def megabytes(bytes : UInt64) : String
  "%.1fM" % (bytes / 1_048_576)
end

puts "  PID STATE        RSS       TIME COMMAND"
FreeBSD::Procstat.processes(user: LibC.getuid).sort_by(&.pid).each do |process|
  printf "%5d %-8s %8s %10.2fs %s\n", process.pid, process.state, megabytes(process.resident_size),
    process.runtime.total_seconds, process.command
end

me = FreeBSD::Procstat.current
puts "\nopen files of #{me}:"
me.files.each do |file|
  line = file.to_s
  if socket = file.socket
    line += " #{socket.local_address || "-"} -> #{socket.peer_address || "-"}"
  end
  puts "  #{line}"
end

puts "\nlargest mappings:"
me.memory_map.sort_by(&.size).last(5).reverse_each do |entry|
  puts "  #{megabytes(entry.size).rjust(8)} #{entry}"
end

soft, hard = me.limits[FreeBSD::Procstat::Limit::OpenFiles]
puts "\nopen files: #{me.limit_usage[FreeBSD::Procstat::Limit::OpenFiles]?} of #{soft || "unlimited"} (hard #{hard || "unlimited"})"
