# Lists the VMs the kernel knows about, like `ls /dev/vmm` with details.
# Must run as root with vmm.ko loaded.
#
#   crystal run examples/bhyve/list.cr
require "../../src/freebsd/bhyve/all"

abort "vmm.ko is not loaded (kldload vmm)" unless FreeBSD::Bhyve.available?
FreeBSD::Bhyve.all.each do |vm|
  topology = vm.topology
  printf "%-20s %4d vCPUs (%d running) %8d MiB\n", vm.name, topology.cpus, vm.active_cpus.size, vm.memory // (1024 * 1024)
  vm.close
end
