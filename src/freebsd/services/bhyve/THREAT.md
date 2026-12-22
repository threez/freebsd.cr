# services/bhyve: security notes

Part of the library-wide [threat model and review](../../../../THREAT.md). Usage is in the [README](README.md). The wrapped code has its own notes in [bhyve/THREAT.md](../../bhyve/THREAT.md).

## Threat

The client is a less trusted manager that asks a root process to run guests. bhyve gets a disk, a tap, a seed image and a console: whatever path or option the client can influence could expose host files or devices, attach a guest to a host interface, or let a guest use all the host's CPUs and memory.

## Controls

- Default deny: without a disk source, bridge and seed directory every command is `Invalid("the bhyve service is not configured")`.
- The wire carries a name, numbers, a size string, a MAC and a tap name, plus one descriptor. The disk path comes from the policy's function of the validated name, the console path from the name; no other option is client controlled.
- The guest name is a whole match of the policy's pattern (at most 64 bytes) before it reaches a path, a VM name or a device name.
- Ranges for vCPUs and memory; the MAC must be well formed and unicast; the tap must be a `tap` that carries the guest's description and is a member of the bridge.
- The seed image is read from the descriptor into the service's own root-only directory with a size limit, written to a temporary name and renamed; the directory is checked (root-owned, no group/other access) on every start.
- `max_guests`; one guest per name; `destroy` does nothing while a guest runs; a VM left behind is destroyed before a start.
- rctl limits on the bhyve process (memory, threads, open files, CPU) unless disabled.
- Failures log their details; the client sees `Failed(operation)` or a readable `Invalid` that quotes no client text (names are never echoed back).
- Guests outlive the client edge by design; a compromised client can stop or start guests within the policy but cannot change what a guest is.

- `:tied` stops every VM whose name matches the policy's pattern when the service starts: the pattern is the service's namespace, do not share it with guests of other tools.
- The saved machine (`<seed_dir>/<name>.json`, 0600, root-only directory) is checked against the policy again before an adopted guest is restarted.

## Residual risks

### BHS-1 Disk contents and the seed are trusted by the guest, not by the host
- Severity: informational
- Status: accepted
- Impact: the disk (a zvol the operator prepared) and the seed image decide what runs in the guest; the service does not inspect them. The guest is an isolation boundary only as far as bhyve is.

### BHS-2 Adoption relies on the bhyve command line
- Severity: low
- Status: accepted
- Impact: adopted guests are found by `/dev/vmm/<name>` plus a `bhyve` process titled `bhyve: <name>` (or with that name as last argument). A process that fakes both would be supervised as a guest (root needed).
