# rctl: security notes

Part of the library-wide [threat model and review](../../../THREAT.md), which has the threat model, the shared controls (`SafeFS`, `AtomicFile`, fail-closed defaults) and the index of all findings. Usage is in the [README](README.md).

## Summary

1 findings: 1 fixed.

| ID | Severity | Status | Finding |
|---|---|---|---|
| JAIL-11 | low | fixed | `Rctl.load_conf(replace: true)` removes all limits first and swallows errors when restoring |

## Controls already in place

- rctl/subject.cr:38-41 subject ids reject `:`, `,`, `/`, `=` and whitespace (rule text injection). Process and user ids must be numeric.
- rctl/resource.cr:100-102,153-156 the action name is checked against an allowlist. Amounts are non-negative, checked for overflow, and parsed by regex.
- rctl/api.cr:139-141 the output buffer grows only up to `kern.racct.rctl.maxbufsize`.
- rctl/conf.cr:23-29 `parse_conf` takes the first word of each line and reports the line number. `load_conf` is all-or-nothing (api.cr:64-74 rolls back on failure).

## Findings

### JAIL-11 `Rctl.load_conf(replace: true)` removes all limits first and swallows errors when restoring
- Severity: low
- Status: fixed
- Where: rctl/conf.cr:46-57 (lines 49-56), `previous.each { |rule| add(rule) rescue nil }`
- Class: authorization (fails open)
- Attacker / precondition: a conf file that is rejected by the kernel (one bad rule); needs root already.
- Impact: between `clear` and `add` every process runs without its limits, and if the restoration of a previous rule fails the limit is gone silently, with only the original error raised.
- Fix: add the new rules first (tagged), then remove the old ones that are not in the new set; log or aggregate the restore failures.
- Control: `Rctl.load_conf(replace: true)` now adds the file's rules not yet present first, then removes the database rules that are not in the file, collecting removal failures and raising the first after all were attempted (`Rctl.replace_plan` computes the sets). No limit is dropped in between and a refused new rule leaves the old database untouched (the added ones are rolled back by `add`).
- Test: spec/rctl/security_spec.cr "replace_plan (JAIL-11)"; the kernel round trip is covered only by the existing root spec (not run here).
- Residual risk / behaviour change: for a moment both old and new rules for one subject coexist (the stricter wins); that is the intended trade for never having none.
