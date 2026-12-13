# FreeBSD::Bhyve

Declare and run bhyve virtual machines from Crystal, and inspect the VMs
the kernel knows about.

```crystal
require "freebsd/bhyve"
```

> **Platform:** FreeBSD only (`FreeBSD::Bhyve::SUPPORTED`). Running and
> inspecting VMs needs root and vmm.ko (`FreeBSD::Bhyve.available?`). UEFI
> guests need the bhyve-firmware package.

bhyve has two halves, and so does this module:

- **The VM in the kernel** (`/dev/vmm/<name>`) holds guest memory and vCPUs.
  `Bhyve::VM` reaches it through libvmmapi(3), the library behind
  bhyvectl(8).
- **The bhyve(8) process** emulates the devices (disks, network, serial
  ports, firmware) and runs the vCPUs. libvmmapi has no device emulation,
  so `Bhyve.create` declares the machine with a DSL, turns it into
  bhyve_config(5) variables, and runs bhyve(8) with them. `Bhyve::Guest`
  is the running process.

This is the same split as `freebsd/jail`: a declarative spec, a handle to
the kernel object, and the process running inside.

## Quick start

```crystal
require "freebsd/bhyve"

guest = FreeBSD::Bhyve.create "web" do
  cpus 2
  memory "2G"
  uefi                           # boot the UEFI firmware
  disk "/vm/web.img"             # virtio-blk
  cdrom "/iso/FreeBSD-15.1-RELEASE-amd64-disc1.iso"
  network "tap0"                 # virtio-net on tap0
  console "/dev/nmdm0A"          # attach with: cu -l /dev/nmdm0B
  vmexit_on_hlt
end

guest.vm.active_cpus             # => [0, 1]
guest.vm.memory                  # => 2147483648
guest.shutdown                   # ACPI power button, the guest shuts down
guest.wait                       # => FreeBSD::Bhyve::ExitReason::PoweredOff
guest.destroy                    # the VM outlives bhyve until destroyed
```

## Declaring a VM

The block of `Bhyve.create` and `Bhyve.spec` is evaluated against a
`Bhyve::Spec`. Each directive records bhyve_config(5) variables, so a
misspelled directive is a compile error and a bad value raises
`InvalidError` before anything starts.

| Directive | Variables / device |
|---|---|
| `cpus 4`, `topology sockets: 1, cores: 2, threads: 2` | `cpus`, `sockets`, `cores`, `threads` |
| `memory "2G"`, `wire_memory` | `memory.size`, `memory.wired` |
| `uefi` / `uefi vars: "/vm/web.vars"` | `bootrom` (bhyve-firmware), `bootvars` |
| `bootrom "/path/fw.fd", vars: …` | `bootrom`, `bootvars` |
| `bhyveload disk: …, console: …, host_root: …, env: {…}` | loads a FreeBSD kernel with bhyveload(8) first (no firmware) |
| `console :stdio` / `"/dev/nmdm0A"` / `tcp: "127.0.0.1:4444"` | `lpc.com1.*` |
| `serial 2, "/dev/nmdm1A"` | `lpc.com2.*` (1..4) |
| `disk "/vm/a.img", type: :virtio \| :nvme \| :ahci, readonly:, nocache:, sync:, nodelete:, sectorsize:` | virtio-blk / nvme / ahci hd |
| `cdrom "/iso/x.iso"` | ahci cd |
| `network "tap0", type: :virtio \| :e1000, mac:` | virtio-net / e1000 with a tap, netgraph or netmap backend |
| `network :slirp, hostfwd: ["tcp::2222-:22"]` | user space networking, host port forwards |
| `framebuffer vnc: "127.0.0.1:5900", width:, height:, wait:, password:` | fbuf, plus an xhci tablet |
| `random` | virtio-rnd |
| `share "src", "/usr/src", readonly: true` | virtio-9p |
| `passthru "2/0/0"` | ppt(4) pass-through |
| `pci "virtio-console", {"port1" => "/tmp/vm.sock"}` | any device model |
| `acpi false`, `destroy_on_poweroff`, `uuid`, `utc_clock`, `vmexit_on_hlt`, `vmexit_on_pause`, `strict_msr false`, `x2apic`, `gdb port: 1234` | the global variables |
| `set "any.variable", value` | anything else |

PCI slots are assigned in order. Slot 0 is the host bridge and slot 31 the
LPC bridge with the serial ports, both always present. Pass `slot:` to pin
a device to a slot. A spec built with `Bhyve.spec` can be started later
(`Bhyve.start(spec)`). It can also be inspected: `#to_config` returns the
variables, `#to_s` a `bhyve -k` config file, and `#to_args` the bhyve(8)
command line.

The specs check the DSL against bhyve(8)'s own parser. A spec must expand
(`config.dump`) to exactly what bhyve builds from the equivalent `-c -m -s
-l …` command line.

## Running guests

```crystal
guest = FreeBSD::Bhyve.start(spec, input: STDIN, output: STDOUT)  # console :stdio
guest.running?
guest.wait                    # => ExitReason (blocks)
guest.wait(5.seconds)         # => ExitReason? (nil while running)
guest.shutdown                # ACPI power button (SIGTERM to bhyve)
guest.poweroff                # hard power off
guest.reset                   # hard reset
guest.kill                    # SIGKILL bhyve; the VM stays
guest.destroy                 # stop bhyve and destroy the VM
guest.error_output            # what bhyve printed to stderr
guest.console_input           # bhyve's stdin (a pipe by default): type into a console :stdio port

FreeBSD::Bhyve.with(spec) do |guest|   # an ephemeral VM, always destroyed
  # …
end
```

`Bhyve.start` returns once the VM's vCPUs run. If bhyve exits before that
(a missing disk or firmware, vmm.ko not loaded), it raises `GuestError`
with bhyve's error output.

`ExitReason` is bhyve's exit status:

| Reason | Meaning |
|---|---|
| `Rebooted` | the guest rebooted; start it again (like vm-bhyve's loop) |
| `PoweredOff` | the guest powered off, or `#poweroff` |
| `Halted` | the guest halted |
| `TripleFault` | the guest crashed |
| `Error` | bhyve failed |
| `Suspended` | the VM was suspended |
| `Killed` | bhyve was killed by a signal |

A FreeBSD guest without UEFI firmware is booted with bhyveload(8): add
`bhyveload` to the spec. It then runs again for every start, as with
vm-bhyve.

What a guest may cost the host is limited with rctl(8) rules on the bhyve
process: `limit :pcpu, 200` (two host cores), `limits { writebps "100m",
action: :throttle }`. They are added right after bhyve starts and go away
when it exits; `guest.rctl.usage` reads the current cost. This needs
`kern.racct.enable=1`; see [`freebsd/rctl`](../rctl/README.md).

CPUs: `pin 0, 2` pins vCPU 0 to host CPU 2 (bhyve `-p`, `vcpu.0.cpuset`),
`host_cpus "2-3"` bounds the whole bhyve process right after it starts, and
`guest.cpuset` reads or changes it later; see
[`freebsd/cpuset`](../cpuset/README.md).

## VMs in the kernel

```crystal
FreeBSD::Bhyve.all                         # => [#<FreeBSD::Bhyve::VM web>, …]
vm = FreeBSD::Bhyve.find("web")            # => VM?
vm.topology                                # => Topology(sockets, cores, threads, max_cpus)
vm.memory                                  # guest memory in bytes
vm.active_cpus; vm.suspended_cpus          # vCPU ids
vm.stats(0)                                # {"number of times hlt was intercepted" => …} (bhyvectl --get-stats)
vm.rtc_time; vm.rtc_time = Time.utc
vm.poweroff; vm.reset; vm.halt             # bhyvectl --force-poweroff / --force-reset
vm.destroy                                 # bhyvectl --destroy
vm.close                                   # release the handle; the VM stays

FreeBSD::Bhyve::VM.create("scratch")       # an empty VM, like bhyvectl --create
```

## Errors

All errors are `FreeBSD::Bhyve::Error`, with `op` and the `errno`:

| Class | When |
|---|---|
| `NotFoundError` | no such VM |
| `ExistsError` | a VM with that name exists |
| `PermissionError` | not root |
| `BusyError` | the VM is busy |
| `InvalidError` | a bad name or value (the DSL raises these before starting) |
| `GuestError` | bhyve(8) or bhyveload(8) failed to start the guest; `#status` |
| `SystemError` | anything else |

## Not covered

Snapshots (`bhyvectl --checkpoint`), NUMA domains,
TPM, and reading or writing guest registers and memory.
