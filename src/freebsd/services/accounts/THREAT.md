# services/accounts: security notes

Part of the library-wide [threat model and review](../../../../THREAT.md). Usage is in the [README](README.md).

## Threat

The client is a less trusted process (a jail manager) that asks a root process to change the user and group files of a jail. The jail's file system is controlled by the jail's root user. A link in the jail's `etc`, a swapped directory or a client-chosen id could make root edit the host's `/etc/master.passwd`, create a second superuser, give a jail user a host group, or install an ssh key that logs in as someone else.

## Controls

- Default deny: without a root prefix and a uid range every command is `Denied("unconfigured")`.
- Names, homes, shells, login classes and groups come from the policy; ids lie in ranges that exclude root, nobody and nogroup. Only accounts and groups in those ranges are touched, and users outside the range cannot be given members.
- No passwords: accounts get `*`. Keys are validated lines without options, so a key cannot run a command or restrict the source.
- The jail root and everything above it must be root-owned and not writable by group or others, reached without symlinks (`TrustedRoot`), so nothing the jail controls is above the jail root.
- Before every edit `etc` is checked to be a real directory, and the files libutil and pwd_mkdb write must not be links; the edit happens only when no jail runs at that root (`require_stopped`), because a running jail's root user could replace `etc` between the check and the write.
- Homes and keys are written through descriptors with `SafeFS` (relative links that stay inside the jail root are followed for homes such as `/home -> usr/home`, none that leave it); `delete_user` with `remove_home` needs the policy's `remove_home` and a home that matches the policy.
- Failures log their details; the client only sees `Failed(operation)` or a fixed reason. Every request is serialised by one lock.

## Residual risks

### ACC-1 A jail started after the check can race an edit
- Severity: medium
- Status: accepted
- Impact: the jail check and the edit are not atomic. If the manager starts the jail while an edit runs, its root user can replace `etc` or a file in it after the checks. Start jails only after the accounts calls returned (the manager serialises both), or provision accounts in a template that has never run.

### ACC-2 pwd_mkdb's temporary names are only partly covered
- Severity: low
- Status: accepted
- Impact: pwd_mkdb(8) creates its databases and temporary files in `etc`; only the known names are checked for links. A jail that ran before can have left other names there. The same advice as for ACC-1 applies: provision before the first start.

### ACC-3 The policy decides who may become powerful
- Severity: low
- Status: accepted
- Impact: a shell, login class or member group in the policy (`wheel`, `operator`) gives the client exactly that for accounts it creates. Keep the lists as short as the jails need.
