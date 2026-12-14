# Entry point for cpuset(2): CPU affinity and NUMA memory domain policy of
# processes, threads, jails, cpusets and IRQs, like cpuset(1).
#
# Provides:
# - `FreeBSD::Cpuset.process` / `.thread` / `.jail` / `.set` / `.irq` /
#   `.domain` — targets with `#cpus`, `#cpus=`, `#available`, `#cpuset_id`,
#   `#assign`, `#domains`, `#set_domains`
# - `FreeBSD::Cpuset.cpus` — every CPU; `.create` — a new set
# - `FreeBSD::Cpuset.list` / `.format` — cpuset(1) CPU lists (`"0-3,6"`)
#
# ```
# require "freebsd/cpuset"
#
# FreeBSD::Cpuset.cpus                      # => [0, 1, 2, 3, 4, 5, 6, 7]
# FreeBSD::Cpuset.process(pid).cpus = "0-1" # pin a process
# FreeBSD::Cpuset.jail(jid).cpus = 2..3     # bound a jail
# FreeBSD::Cpuset.process.domains           # => first-touch:0
# ```
#
# A process may change its own and its children's affinity within its set;
# changing other users' processes, jails and sets needs root.
module FreeBSD::Cpuset
  # True when running on a platform with cpuset(2) (FreeBSD).
  SUPPORTED = {{ flag?(:freebsd) }}
end

require "./sysctl"
require "./cpuset/errors"
require "./cpuset/lib_cpuset"
require "./cpuset/cpu_list"
require "./cpuset/target"
require "./cpuset/api"
