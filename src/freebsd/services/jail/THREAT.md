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
| JL-2 | medium | open | The root and its `dev` directory are checked before the mounts and the jail are made |
| JL-3 | low | open | An adopted jail is cleaned up from its name only |
| JL-4 | low | open | No rctl event stream (OOM, limit hits); usage is polled |

### JL-1 The jail's rc scripts run as root in a jail whose content other services install
- Severity: medium
- Status: accepted
- Where: src/freebsd/services/jail/handler.cr (`run_in`)
- Impact: `start` runs `/etc/rc` of the jail as the jail's root. What it contains is whatever Files, Accounts and Pkg put there, so the jail's content is as trusted as the policies of those services. The jail is confined by the parameter set (securelevel and `allow.*` as the policy allows), `enforce_statfs`, the devfs ruleset and the limits.
- Residual risk: a policy that allows `allow.mount*`, `allow.raw_sockets` or similar gives the jail's root more than the default; keep the allow-list short.

### JL-2 The root and its `dev` directory are checked before the mounts and the jail are made
- Severity: medium
- Status: open
- Where: src/freebsd/services/jail/handler.cr (`check_root!`, `build`)
- Impact: `Spec#create` mounts devfs at `<root>/dev` and calls `jail_set` with the path; both resolve the path again. The parents are root-owned and not group/world-writable, so only root could swap a component in between (a root that cooperates with the client does not need this service), but the root directory itself and `dev` may belong to anyone: whoever owns them can replace `dev` with a symlink and make the devfs mount land elsewhere.
- Residual risk: the directories the service is given should be root-owned (the Files and ZFS services create them); the service does not require the root directory itself to be root-owned.

### JL-3 An adopted jail is cleaned up from its name only
- Severity: low
- Status: open
- Where: src/freebsd/services/jail/handler.cr (`teardown`)
- Impact: cleanup unmounts `<root>/dev` and removes the rctl rules of the jail by name. A jail whose mounts were changed by someone else keeps them; `unmount` is forced.
- Residual risk: other mounts (nullfs shares) are the Mount service's to remove.

### JL-4 No rctl event stream (OOM, limit hits); usage is polled
- Severity: low
- Status: open
- Impact: a daemon that wants to restart a jail that hit its memory limit has to poll `usage`; the devd `rctl` event is not forwarded.
- Residual risk: functional, not a security risk.
