# cpuset: security notes

Part of the library-wide [threat model and review](../../../THREAT.md), which has the threat model, the shared controls (`SafeFS`, `AtomicFile`, fail-closed defaults) and the index of all findings. Usage is in the [README](README.md).

## Summary

1 findings: 1 fixed.

| ID | Severity | Status | Finding |
|---|---|---|---|
| JAIL-4 | medium | fixed | Cpuset list parsing allocates the whole range before validating it (untrusted `cpu.cpus`) |

## Controls already in place

- cpuset/cpu_list.cr:20,66 CPU numbers are restricted to 0..1023 and the mask is bounds-checked. cpuset/api.cr:83 refuses an empty list (a CPU set that leaves nothing to run on).
- cpuset/api.cr:67,109 fixed-size masks (1024 CPUs, 256 domains) are passed with a matching byte size.

## Findings

### JAIL-4 Cpuset list parsing allocates the whole range before validating it (untrusted `cpu.cpus`)
- Severity: medium
- Status: fixed
- Where: cpuset/cpu_list.cr:46-59 (`parse_list`, `(first..last).to_a`) and 14-18 (`cpus.to_a` for Range), then the range check at 19-21; reached from oci/converter.cr:405-411 and jail/spec.cr:345.
- Class: resource exhaustion / parsing untrusted input
- Attacker / precondition: author of config.json (`linux.resources.cpu.cpus` or `freebsd.resources.cpu.cpus`, string field with no length check).
- Impact: `"cpus": "0-2147483647"` makes `parse_list` build a roughly 8 GiB array (several such parts add up) before the 0..1023 check, so `OCI.convert` (and a daemon using it) runs out of memory or aborts instead of raising `InvalidConfigError`. The `ArgumentError` rescue at converter.cr:408 only helps once the allocation succeeded.
- Evidence: `flat_map` returns the expanded array; validation happens afterwards in `list`. Verified by reading; not executed (it would allocate GBs).
- Fix: validate bounds in `parse_list` before expanding (`raise unless 0 <= first <= last < 1024`) and check `Range` bounds before `to_a`. Cap the string length.
- Control: cpuset/cpu_list.cr validates bounds before expanding: `MAX_CPUS = 1024`; ranges (`Range` and `"a-b"` text) are checked against 0..1023 before `to_a`, digit strings that overflow Int32 are out of range, text longer than `MAX_LIST_LENGTH` (4096 bytes) is refused. OCI turns the ArgumentError into InvalidConfigError.
- Test: spec/cpuset/security_spec.cr (huge ranges, overlong list, ordinary lists), spec/oci/policy_spec.cr "rejects a huge cpu range without allocating it".
- Residual risk / behaviour change: none for valid input; ranges such as `1000..1024` now raise earlier (same exception class, ArgumentError).
