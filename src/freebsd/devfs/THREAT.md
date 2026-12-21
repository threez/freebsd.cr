# devfs: security notes

Part of the library-wide [threat model and review](../../../THREAT.md), which has the threat model, the shared controls (`SafeFS`, `AtomicFile`, fail-closed defaults) and the index of all findings. Usage is in the [README](README.md).

## Summary

1 findings: 1 partly-fixed.

| ID | Severity | Status | Finding |
|---|---|---|---|
| FS-6 | low | partly-fixed | Devfs rulesets are replaced non-atomically and rollback failure is swallowed (fail-open window) |

## Also affected

Findings recorded under another module that touch this one:

- FS-7 (low, partly-fixed): Path-based operations follow symlinks by default and use check-then-use (ACL, ExtAttr, FileFlags, Mount, Devfs) (see [THREAT.md](../../../THREAT.md))
- FS-8 (low, fixed): Embedded NUL bytes silently truncate strings passed to C (see [THREAT.md](../../../THREAT.md))

## Controls already in place

- src/freebsd/devfs/rule.cr:52-54,59-62 mode 0..0o7777, included ruleset 1..65535 and rule number 0..65535 are range checked
- src/freebsd/devfs/rule.cr:65-67 pattern must be 1..199 bytes, so the copy into the 200-byte `dr_pathptrn` (rule.cr:175) cannot overflow and stays NUL-terminated (struct is zero-initialised)
- src/freebsd/devfs/rule.cr:68-70 a rule needs an action; rule.cr:46 hide and unhide are mutually exclusive
- src/freebsd/devfs/rule.cr:92-100 user and group names are resolved through System::User/Group and raise when unknown
- src/freebsd/devfs/conf.cr:32,38-39 section header regex is anchored and only `add` lines are accepted; errors carry file:line
- src/freebsd/devfs/ruleset.cr:18 ruleset number 1..65535; ruleset.cr:281 the devfs mount is opened `O_RDONLY | O_CLOEXEC` and closed in `ensure`
- src/freebsd/devfs/ruleset.cr:87-94 `add(Enumerable)` is all-or-nothing (rolls back rules it added)

## Findings

### FS-6 Devfs rulesets are replaced non-atomically and rollback failure is swallowed (fail-open window)
- Severity: low
- Status: partly-fixed
- Where: src/freebsd/devfs/ruleset.cr:116-127 (`replace`), :238-244 (`Devfs.define`), conf.cr:61-65 (`load_conf`)
- Class: authorization (fails open) / sandboxing
- Attacker / precondition: a privileged caller that reloads rules while jails or mounts use the ruleset; the second `add` fails (bad rule, race with another writer) or the process dies between `clear` and `add`.
- Impact: `replace` first deletes every rule (`clear`, :119-120), then adds the new ones. Between those two steps, and permanently if `add` raises and the restore `add(old) rescue nil` (:124) also fails, the kernel has an empty ruleset (and forgets it, per the doc at :110-111). Mounts that applied the ruleset when new nodes appear then no longer have the `hide` rules (jail `/dev` exposing `/dev/mem`, disks), which is the opposite of what a hardening ruleset is for. I did not verify the kernel's exact behaviour for a mount whose ruleset number has been forgotten.
- Evidence: ruleset.cr:119-126; the error from the failed restore is discarded.
- Fix: add the new rules under a temporary free ruleset number (`free_number`), apply/use it, then swap; or at least surface the restore failure (raise it together with the original) and document that `replace` is not atomic. `rules.each ... add` could also be preceded by a dry validation of all rules.
- Control: `Devfs::Ruleset#replace` converts every new rule to its kernel form before deleting anything (a bad rule raises before the old rules are touched), and when adding fails and the restore also fails it raises the new `Devfs::RestoreError` (carries both messages, `cause` and `restore_error`) instead of swallowing the second failure. The doc and README now state it is not atomic (src/freebsd/devfs/ruleset.cr:116-150, errors.cr). `Devfs.with_mount` opens with `O_NOFOLLOW` and refuses NUL.
- Test: spec/devfs/devfs_spec.cr "rejects rules the kernel would not take" (NUL pattern). The replace/restore path needs root and a devfs: no spec added (the existing root spec "replaces rules all or nothing" still covers the normal path).
- Residual risk / behaviour change: the empty window between clear and add remains (the kernel has no swap call); callers should define rulesets before the jails using them start. `replace` can now raise `RestoreError` (a subclass of `Devfs::Error`).
