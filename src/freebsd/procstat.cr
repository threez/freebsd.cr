# Entry point for process inspection over libprocstat(3) and the
# kern.proc sysctls — what ps(1) and procstat(1) show: processes and
# threads, open files with socket addresses and Capsicum rights, memory
# maps, command lines and environments, resource limits and usage.
#
# ```
# require "freebsd/procstat"
#
# FreeBSD::Procstat.processes(user: "www").each do |process|
#   puts "#{process.pid} #{process.command} #{process.resident_size}"
# end
#
# me = FreeBSD::Procstat.current
# me.files.select(&.socket?).each { |file| p file.socket.try(&.local_address) }
# me.memory_map.sum(&.size)
# me.arguments # => ["./app", "--port", "8080"]
# ```
#
# Your own processes need no privileges; other users' need root.
module FreeBSD::Procstat
  # True when running on a platform with libprocstat (FreeBSD).
  SUPPORTED = {{ flag?(:freebsd) }}
end

require "socket"
require "system/user"
require "./capsicum/errors"
require "./capsicum/lib_capsicum"
require "./capsicum/capability"
require "./rctl"
require "./procstat/errors"
require "./procstat/lib_procstat"
require "./procstat/process"
require "./procstat/files"
