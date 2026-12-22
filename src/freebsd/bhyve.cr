# Entry point for bhyve bindings: the VM kernel objects through
# libvmmapi(3), and guests run by bhyve(8), declared with a DSL.
#
# Provides:
# - `FreeBSD::Bhyve.create` / `.spec` / `.start` / `.with` — declare a VM
#   (cpus, memory, firmware, disks, network, consoles, …) as
#   bhyve_config(5) variables and run it; `Guest` waits for it, shuts it
#   down, powers it off, kills or destroys it
# - `FreeBSD::Bhyve::VM` / `.all` / `.find` — the kernel's VMs: create,
#   destroy, topology, memory, active vCPUs, statistics, the guest's clock,
#   reset and power off
#
# ```
# The core does not load rctl or cpuset; opt in with `freebsd/bhyve/rctl`
# (`Spec#limit`, `Guest#rctl`) and `freebsd/bhyve/cpuset` (`Spec#numa`, `#pin`,
# `#host_cpus`, `Guest#cpuset`), or `freebsd/bhyve/all` for both.
#
# require "freebsd/bhyve/all"
#
# guest = FreeBSD::Bhyve.create "web" do
#   cpus 2
#   memory "2G"
#   uefi
#   disk "/vm/web.img"
#   network "tap0"
#   console "/dev/nmdm0A"
# end
# guest.wait # => FreeBSD::Bhyve::ExitReason::PoweredOff
# ```
#
# Everything that touches VMs needs root and vmm.ko.
module FreeBSD::Bhyve
  # True when running on a platform with bhyve (FreeBSD).
  SUPPORTED = {{ flag?(:freebsd) }}
end

require "./sysctl"
require "./kld"
require "./bhyve/errors"
require "./bhyve/lib_vmmapi"
require "./bhyve/vm"
require "./bhyve/vcpu"
require "./bhyve/spec"
require "./bhyve/guest"
