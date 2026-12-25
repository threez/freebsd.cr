# services/jail: security notes

Part of the library-wide [threat model and review](../../../../THREAT.md). Usage is in the [README](README.md).

## Threat

The client is a less trusted process (a jail manager) that asks a root process to create, start and remove jails. A jail created with chosen parameters could expose the host (`path`, a nullfs mount, `allow.mount`, `allow.raw_sockets`, `securelevel 0`, `children.max`, `enforce_statfs 0`, the host's network), run a command of the client's choice as root in a jail whose root the client controls, be used to remove or inspect a jail the service did not create, or exhaust the host (memory, processes, jails).

## Controls

- Default deny: without a root function, an owner and `max_jails` every command is `Invalid("the jail service is not configured")`.
- The client sends no path: the root of a jail is `<prefix>/<name>` from the policy. The root is walked from `/` with `SafeFS` and every directory must be owned by root and not group/world-writable (`TrustedRoot`); it must be a real directory with a `dev` directory.
- The client sends no command: `start` and `stop` run two fixed commands of the jail (`/bin/sh /etc/rc`, `/bin/sh /etc/rc.shutdown jail`) with a minimal environment, a timeout and a kill.
- Only the policy's fixed parameter set is applied: `path`, `persist`, `host.hostname`, `enforce_statfs` (2), `devfs_ruleset`, `children.max` (0), `meta.owner`, a devfs mount with the policy's ruleset, and the vnet interface. Everything else needs an allow-list entry with a value pattern; names the service sets itself (`RESERVED`, `meta.*`, `env.*`) cannot be listed (checked when the policy is built) or sent.
- Limits are bounded by the policy: CPUs must be a subset of the policy's, memory and processes at most the maximum (defaults: the maximum), the number of jails at most `max_jails` counted under the service's lock.
- The interface must be an `epairNb` whose description is the policy's description of this jail; another interface, or an epair described for another jail, is refused before the jail exists.
- Ownership is `meta.owner`: the service only touches jails that carry its mark and whose name matches the pattern, so it cannot remove, start or measure a host jail or another manager's jail.
- Names are checked against a full-match pattern (at most 64 bytes) before anything is looked up; the name ends up in an rctl rule and a path.
- Failures log their details; the client only sees `Invalid(reason)` (fixed, specific texts) or `Failed(operation)`.

## Findings

| ID | Severity | Status | Finding |
|---|---|---|---|
| JL-1 | medium | accepted | The jail's rc scripts run as root in a jail whose content other services install |
| JL-2 | medium | mitigated | The root and its `dev` directory are checked before the mounts and the jail are made |
| JL-3 | medium | mitigated | A forced unmount at `<root>/dev` could follow a symlink the jail left |
| JL-4 | low | mitigated | Limit hits were only visible by polling `usage` |

### JL-1 The jail's rc scripts run as root in a jail whose content other services install
- Severity: medium
- Status: accepted
- Where: src/freebsd/services/jail/handler.cr (`run_in`)
- Impact: `start` runs `/etc/rc` of the jail as the jail's root. What it contains is whatever Files, Accounts and Pkg put there, so the jail's content is as trusted as the policies of those services. The jail is confined by the parameter set (securelevel and `allow.*` as the policy allows), `enforce_statfs`, the devfs ruleset and the limits.
- Residual risk: a policy that allows `allow.mount*`, `allow.raw_sockets` or similar gives the jail's root more than the default; keep the allow-list short.

### JL-2 The root and its `dev` directory are checked before the mounts and the jail are made
- Severity: medium
- Status: mitigated
- Where: src/freebsd/services/jail/handler.cr (`check_root!`, `build`)
- Impact: `Spec#create` mounts devfs at `<root>/dev` and calls `jail_set` with the path; both resolve the path again. Whoever can replace `dev` with a symlink in between makes the devfs mount land elsewhere on the host.
- Control: the root itself and every directory above it must be root-owned and not writable by group or others (`TrustedRoot`), so only root can replace `dev`; the check runs again right before the mount (`before_mount`).
- Residual risk: another running jail whose root user can write to the same directory (a nullfs share of it) could still win the short race. Do not share a jail's root directory.

### JL-3 A forced unmount at `<root>/dev` could follow a symlink the jail left
- Severity: medium
- Status: mitigated
- Where: src/freebsd/services/jail/handler.cr (`unmount_devfs`)
- Impact: cleanup force-unmounted `<root>/dev` by path. If the devfs was gone already, the jail's root could have left a symlink there to a mount point of the host, which the unmount would have followed.
- Control: only a mount whose own path is exactly `<root>/dev` and whose type is devfs is unmounted; symlinks are not resolved. While it is mounted, `dev` cannot be replaced.
- Test: spec/services/jail_spec.cr "unmounts only a devfs, never what a symlink at dev points to".
- Residual risk: other mounts (nullfs shares) are the Mount service's to remove.

### JL-4 Limit hits were only visible by polling `usage`
- Severity: low
- Status: mitigated
- Control: a `devctl` rule next to each `deny` rule and the `limit` event. Only rules for jails of the service are reported, the values come from the rule, and events are bounded to one per jail and resource every 10 seconds.
- Residual risk: the kernel's own limit on these messages (`kern.racct.rctl.devctl_rate_limit`) is shared by all jails, so a busy jail can hide another's event. Treat a missing event as unknown, not as fine.
