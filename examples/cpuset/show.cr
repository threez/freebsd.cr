# Shows the CPUs and domain policy of a process (default: this one), like
# `cpuset -g -p pid`.
#
#   crystal run examples/cpuset/show.cr -- 1234
require "../../src/freebsd/cpuset"

target = ARGV.first?.try { |pid| FreeBSD::Cpuset.process(pid.to_i) } || FreeBSD::Cpuset.process
puts "#{target}: mask #{FreeBSD::Cpuset.format(target.cpus)}"
puts "  set #{target.cpuset_id} allows #{FreeBSD::Cpuset.format(target.available)}"
puts "  domain policy #{target.domains}"
puts "system: #{FreeBSD::Cpuset.cpus.size} CPUs, #{FreeBSD::Cpuset.domain_count} memory domain(s)"
