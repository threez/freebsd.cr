# mac: security notes

Part of the library-wide [threat model and review](../../../THREAT.md), which has the threat model, the shared controls (`SafeFS`, `AtomicFile`, fail-closed defaults) and the index of all findings. Usage is in the [README](README.md).

## Summary

1 findings: 1 fixed.

| ID | Severity | Status | Finding |
|---|---|---|---|
| JAIL-17 | low | fixed | MAC bsdextended rule DSL passes some strings through unvalidated |

## Controls already in place

- mac/do.cr:152-166 and mac/portacl.cr:89-105 rule input is parsed into typed rules and re-serialised with `to_s`, so a crafted string cannot smuggle extra rules into the sysctl. The mac_do uid/gid range is checked (do.cr:197) and PortACL ports/ids are range-checked (portacl.cr:45,75,180).
- mac/bsdextended.cr:83-90 rule text is parsed by libugidfw with a 1024-byte error buffer. Rules are re-read from the kernel through the same library.

## Findings

### JAIL-17 MAC bsdextended rule DSL passes some strings through unvalidated
- Severity: low (could not verify)
- Status: fixed
- Where: mac/bsdextended.cr:265-267 (`mode(letters : String)` is stored unchecked), 308-309 (`type_letters` returns a String as is), 277-282 (`id_condition` rejects only ' ' and empty, not tab/newline), 251 (`filesys`), 269-275 (`to_s`)
- Class: parsing untrusted input (injection into a generated rule)
- Attacker / precondition: an application that feeds untrusted strings into `RuleBuilder`.
- Impact: extra clauses (for example `\tobject uid 0 ...`) could be spliced into the rule text sent to libugidfw. I did not verify how libugidfw tokenises whitespace, so whether this changes the rule is unconfirmed. libugidfw may reject trailing tokens after `mode`.
- Fix: whitelist `[A-Za-z0-9_:./-]` for uid/gid/filesys values and `[arswxn]*` / `[ardbclsp]*` for letters.
- Control: bsdextended RuleBuilder whitelists values: uid/gid/jail/filesys must match `[A-Za-z0-9_:.\/-]+` (one token), `mode(letters)` must match `[arswxn]+`, type letters `[ardbclsp]+`; otherwise `MAC::InvalidError`.
- Test: spec/mac/security_spec.cr "rule builder input (JAIL-17)".
- Residual risk / behaviour change: a file system path containing spaces or other characters is no longer accepted in `filesys:` (it could not be tokenised by ugidfw anyway). `Rule.parse(text)` of arbitrary text is unchanged: it is passed to libugidfw as written.
