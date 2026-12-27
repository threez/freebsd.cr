# services/mount: security notes

Part of the library-wide [threat model and review](../../../../THREAT.md). Usage is in the [README](README.md).

## Threat

The client is a less trusted process (a jail manager) that asks a root process to mount file systems. A mount point or source it chooses could expose the host (`/`, `/etc`, another jail's data) inside a jail, hide host files under a mount, unmount a host file system, follow a symlink out of the jail directory, or fill the mount table.

## Controls

- Default deny: without a target prefix every command is `Denied("unconfigured")`; `nullfs` and `linux` have their own switches (`types`, `linux`).
- Every path is a clean absolute path of plain components, strictly below a prefix by component, before anything is looked up. Nothing from the client is used as an option name, a filesystem type or a command: types are fixed in the handler, options are constants.
- A nullfs source must lie below a source prefix; the service never mounts a directory outside them.
- The source and the target are walked from `/` with `SafeFS` (no symlink in any component), and every directory above them must be owned by root and not writable by group or others. That narrows the window between the check and nmount(2) to changes only root can make.
- Mounts are made `nosuid` (optionally `noexec`) and `nocover`: never on top of another mount, so a mount cannot hide or replace an existing one, and a repeated identical request is recognised instead of stacked.
- Ownership is derived from the live mount table (type, target prefix, nullfs source prefix), so `unmount` and `unmount_all` cannot touch a host mount, and a service restart loses nothing.
- The linuxulator's devfs is mounted with ruleset 4 (`devfsrules_jail`), plus `shm`. The kernel applies the ruleset of a jail only to a devfs mounted from inside it, so without this root in the jail could read and write the host's disks and memory. When ruleset 4 has no rules, `linux` fails instead of mounting an unfiltered devfs.
- `unmount` never forces; a busy mount is reported as `Busy`.
- `max_mounts` bounds the owned mounts, counted from the live table under the service's lock.
- Failures log their details; the client only sees `Failed(operation)`. Every request is serialised by one lock.

## Residual risks

### MNT-1 The source directory itself is not required to be root-owned
- Severity: low
- Status: accepted
- Impact: only the directories above a source or target are checked; the directory mounted may belong to anyone (a share often does). The jail then sees its content, as intended. A user who owns the source can replace files in it, which the share is for.

### MNT-2 nmount(2) resolves the path again
- Severity: low
- Status: accepted
- Impact: the kernel walks the path once more. Parents are root-only, so only root could swap a component between the check and the mount; a root that cooperates with the client does not need this service.

### MNT-3 Mounts of the types a policy allows stay mounted if the service is not asked to unmount
- Severity: low
- Status: accepted
- Impact: the service has no lifecycle tie to the jails; the caller calls `unmount_all` when a jail stops. A stale mount is visible with `mounts` and removable with the same API.
