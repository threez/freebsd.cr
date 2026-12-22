# FreeBSD::Services::Bhyve

Run bhyve guests for an unprivileged manager, as a privsep service. The root
side of a bhyve manager: the client names a guest and its parameters, the
service builds the spec itself (disk, console, firmware, options), checks the
guest's tap, copies the seed image from a descriptor, supervises the guest
and limits it with rctl. It wraps `FreeBSD::Bhyve` (`spec`, `Guest`, `VM`),
`FreeBSD::Rctl`, `FreeBSD::Net` and `FreeBSD::Procstat`.

```crystal
require "freebsd/services/bhyve"

policy = FreeBSD::Services::Bhyve::Policy.new(
  name: /[a-z][a-z0-9-]{0,30}/,
  disk: FreeBSD::Services::Bhyve::Policy.zvol("tank/vm"),   # /dev/zvol/tank/vm/<name>
  bridge: "vmswitch", tap_description_prefix: "fbsd-hv:",   # same prefix as Services::Switch
  cpus: 1..64, memory_min: "128M", memory_max: "256G",
  max_guests: 1024, max_seed: 16_i64 << 20,
  seed_dir: "/var/db/fbsd-hv/seed",                         # root-only (0700)
  uefi: true, yield_idle: true, rtc_utc: true, rctl: true, adopt: true)
server = FreeBSD::Services::Bhyve::Server.new(policy)
```

`Server.new` without a policy denies everything.

## API

```crystal
record Machine, name : String, cpus : Int32, memory : String, mac : String, tap : String
record Running, name : String, pid : Int64
```

| Command | Arguments | Returns | What it does |
| --- | --- | --- | --- |
| `start` | `machine`, `seed : IO::FileDescriptor` | | Checks the machine and its tap, copies the seed image into `seed_dir`, destroys a VM left by a killed bhyve, waits up to 5 s for the zvol node, starts bhyve and returns once it runs. A reboot starts the guest again |
| `console` | `name` | `IO::FileDescriptor` | The host end `/dev/nmdm-<name>B`, non-blocking and raw. Callable before `start` (opening it creates the pair) |
| `stop` | `name`, `timeout_seconds`, `force` | `Bool` | ACPI power button, then (with `force`) power off, then kill; true when the guest is gone |
| `destroy` | `name` | | Removes the VM in vmm(4) and the seed copy; does nothing while the guest runs or starts |
| `shutdown_all` | | | Stops every guest (forced after `shutdown_timeout`) |
| `running` | | `Array(Running)` | The guests that run, including adopted ones |

Events: `started(name, pid)` (after every start, also after a reboot) and
`stopped(name, reason)` (`ExitReason#to_s`, `"failed: …"`, or `"adopted guest
exited"`).

Errors (benign): `Invalid(reason)` with a readable reason ("cpus out of range
(1..64)", "tap0 is not the tap of t1", "memory out of range (128M..256G)", "t1
is already running"), `Failed(operation)` (details in the service's log).

## What the service decides

- **Spec**: `cpus`, `memory`, UEFI, the disk (`policy.disk.call(name)`), the seed
  as a cdrom, virtio-net on the tap with the MAC, the console on
  `/dev/nmdm-<name>A`, `vmexit_on_hlt`/`pause` (`yield_idle`), UTC clock
  (`rtc_utc`) and `destroy_on_poweroff`. The client sends none of it.
- **Tap**: it must exist, be a `tap`, carry the description
  `"#{prefix}#{name}"` and be a member of the bridge, so a guest cannot be put on
  a host interface or another guest's tap.
- **rctl** on the bhyve process (`rctl: true`): `memoryuse` = RAM + 1 GiB,
  `nthr` = vCPUs + 64, `openfiles` 1024, `pcpu` = 100 per vCPU. One warning
  when `kern.racct.enable` is 0.
- **Seed**: at most `max_seed` bytes, read from the descriptor into `seed_dir`
  (checked to be a directory of root with no group or other access); no path
  of the client is opened.

## Surviving restarts

`on_edge_closed` leaves the guests running: a restarted client calls
`running` and takes them over. With `adopt: true`, guests that run when the
service itself starts are found again (the VM in `/dev/vmm/<name>` whose bhyve
process is titled `bhyve: <name>`, or has the name as its last argument) and supervised, so the service
can be a `restart: :on_failure` process without orphaning guests. An adopted
guest has no `Guest` handle: `stop` powers the VM off and signals the process.

`start` refuses a guest whose bhyve process the service does not know
(`Invalid("<name> runs outside the service")`) instead of destroying its VM
under it. The service logs a line when a guest stops.

See [THREAT.md](THREAT.md).
