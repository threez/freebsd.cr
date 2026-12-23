# services/files: security notes

Part of the library-wide [threat model and review](../../../../THREAT.md). Usage is in the [README](README.md).

## Threat

The client is a less trusted process (a jail manager) that asks a root process to write files into a jail's file system. The jail's content is controlled by the jail's root user: every directory and symlink below the jail root can be changed while the service works. A path the client chooses, or a link the jail plants, could make a root write land on the host (`/etc/rc.d`, another jail), or install a setuid binary or a file with the wrong owner.

## Controls

- Default deny: without a root prefix and a rule every command is `Denied("unconfigured")`.
- The client never names an absolute path: a jail root strictly below a configured prefix (clean absolute path, plain components) and a plain relative path. Both are validated before anything is looked up.
- Only paths a rule matches entirely are touched, with the modes and owners that rule lists; setuid, setgid and sticky bits are refused; content is bounded by the rule's `max_size` (and by the privsep frame limit of 1 MiB).
- The jail root is walked from `/` with `SafeFS` (no symlink in any component) and it and every directory above it must be owned by root and not writable by group or others, so only root can move the jail root between the check and the write.
- Below the root every step is `openat` with no-follow on a descriptor (`SafeFS.write_file`): a symlink anywhere in the path is refused, the file is written next to its final name and renamed over it, so a link or a hard link planted in the jail is never written through. An existing non-regular file or symlink is refused.
- `remove` unlinks regular files only (`unlinkat` without `AT_REMOVEDIR`); `digest` reads a regular file without blocking on a device or FIFO.
- Failures log their details; the client only sees `Failed(operation)` or a fixed `Denied` reason. Every request is serialised by one lock.

## Residual risks

### FIL-1 The jail can race content, not location
- Severity: low
- Status: accepted
- Impact: the jail's root user can replace a file or directory below the jail root while the service works. Writes follow descriptors, so they stay inside the jail; the worst case is that the jail sees or loses the file it owns anyway.

### FIL-2 Modes and owners are what the rules list
- Severity: low
- Status: accepted
- Impact: a rule that allows an owner or a world-writable mode gives the client exactly that. Keep `modes` and `owners` as narrow as the file needs.

### FIL-3 Parents are made with mode 0755 and owner root
- Severity: info
- Status: accepted
- Impact: `create_parents` makes missing directories as root with 0755, which may differ from what the jail would expect; a rule that needs other ownership for parents has to find them present.
