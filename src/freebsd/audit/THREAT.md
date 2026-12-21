# audit: security notes

Part of the library-wide [threat model and review](../../../THREAT.md), which has the threat model, the shared controls (`SafeFS`, `AtomicFile`, fail-closed defaults) and the index of all findings. Usage is in the [README](README.md).

## Summary

4 findings: 4 fixed.

| ID | Severity | Status | Finding |
|---|---|---|---|
| SYS-1 | medium | fixed | BSM exec-args/env token pre-allocates an array of attacker-chosen size |
| SYS-2 | low | fixed | Time fields and other conversions in BSM headers raise non-ParseError exceptions |
| SYS-3 | low | fixed | Audit text tokens are built by concatenation with no escaping (forgeable fields) |
| SYS-4 | low | fixed | Audit commit errors are ignored (silent loss of audit records) |

## Controls already in place

- audit/trail/reader.cr:86 BSM record size bounded (18 bytes .. 64 MiB) before allocation; truncated stream becomes `ParseError` (reader.cr:55).
- audit/trail/token.cr:741-746 `Decoder#take` checks `size < 0 || size > remaining` before slicing; every integer read goes through it.
- audit/trail/token.cr:559-561 `IndexError` while decoding becomes `ParseError`.
- audit/trail/token.cr:712 `ip(size)` accepts only 4 or 16 bytes; token.cr:628 DATA unit is whitelisted via a lookup table.
- audit/trail/token.cr:726-731, 733-739 strings are cut at the first NUL inside the token bounds; `c_string` raises on an unterminated string instead of reading on.
- audit/trail/token.cr:584 group count is a u16 (max 65535) before `Array.new`.
- audit/pipe.cr:130-131 `File.new(path, "r")` (Crystal opens with O_CLOEXEC); the ioctl request numbers are computed with the size masked to 13 bits (pipe.cr:46,50); `ioctl` retries only on EINTR (pipe.cr:261).
- audit/pipe.cr:98-107 pipe is closed if the preselection fails during `open`.
- audit/event_database.cr:63-64 unknown audit class names raise `InvalidArgumentError` (no silent mask); event_database.cr:93,104 numeric fields parsed with `to_u16?`/`to_u32?`, bad lines skipped.
- audit/record.cr:70,75,109,117 addresses go through `inet_pton` and are rejected unless it returns 1; record.cr:125-131 a token that `au_write` refuses is freed (no leak) and `strict: true` raises.
- audit/event.cr:28-32 an exception in the block discards the record (`AU_TO_NO_WRITE`) instead of committing a half-built one.

## Findings

### SYS-1 BSM exec-args/env token pre-allocates an array of attacker-chosen size
- Severity: medium
- Status: fixed
- Where: audit/trail/token.cr:578-580 (`count = u32; Array.new(count.to_i) { c_string }`)
- Class: parsing untrusted input / resource exhaustion / memory
- Attacker / precondition: whoever controls the bytes of a trail file or stream parsed with `Trail::Reader`, `Trail.parse`, `Trail.each_record` (for example an uploaded or collected trail file, `auditreduce` output from another host). Records produced by the local kernel via `Pipe` are well-formed, so for those it is not reachable.
- Impact: a 10-byte token can request up to 2^31-1 elements (about 16 GiB of pointers) before a single string is read; the process aborts with out-of-memory or is OOM-killed (a root audit-analysis daemon is taken down). For counts above `Int32::MAX` the `to_i` raises `OverflowError` (not `ParseError`), so callers that rescue `ParseError` crash instead.
- Evidence: `Array.new(n) { }` allocates `n` slots first; the loop only fails later in `c_string` (token.cr:735) when the record runs out. The record size cap (reader.cr:86) limits the byte stream to 64 MiB but not this count. Verified by reading; `(4000000000_u32).to_i` raising `OverflowError` confirmed with a tiny `crystal run`. I did not run the allocation itself.
- Fix: before allocating, reject `count > remaining` (each string needs at least 1 byte: `raise ParseError.new(...) if count > remaining`), and build the array with `Array(String).new` plus `count.times { << c_string }`.
- Control: `Decoder#bounded_count` (audit/trail/token.cr) rejects an element count whose minimum encoded size exceeds the bytes remaining in the record before anything is allocated; exec_args/exec_env and newgroups now build their arrays with `Array.new(count)` of a verified count and a `count.times` loop. A bad count raises `Trail::ParseError`.
- Test: spec/audit/security_spec.cr "refuses an exec_args count far above the bytes left (SYS-1)", "parses an honest exec_args token"
- Residual risk / behaviour change: none for valid trails. A single record is still capped at 64 MiB by the reader.

### SYS-2 Time fields and other conversions in BSM headers raise non-ParseError exceptions
- Severity: low
- Status: fixed
- Where: audit/trail/token.cr:648-650 (64-bit header: `u64.to_i64!`, `Time.unix(seconds) + millis.milliseconds`), token.cr:706-708 (file token), token.cr:614,645,661 (`u32.to_i` for address length)
- Class: parsing untrusted input
- Attacker / precondition: same as SYS-1 (foreign trail bytes).
- Impact: a crafted header makes `Reader#next_record` raise `OverflowError` or `ArgumentError` instead of `ParseError`; consumers that tolerate "bad record" by rescuing `ParseError`/`Audit::Error` die, and the stream cannot be resynchronised.
- Evidence: experiment: `Time.unix(0x7fffffffffffffff_i64)` raises `OverflowError`, `Time.unix(0) + 0x7fffffffffffffff.milliseconds` raises `ArgumentError`.
- Fix: validate seconds/millis ranges (for example `millis < 1000`, seconds within the supported `Time` range) and wrap the conversions to raise `ParseError`; or rescue `OverflowError | ArgumentError` in `Decoder#token` and re-raise as `ParseError`.
- Control: header and file-token times go through `Decoder#time` (seconds <= 253402300799, millis <= 999999999, else ParseError); address lengths go through `Decoder#length` (> Int32::MAX is ParseError); `Decoder#token` additionally rescues `OverflowError | ArgumentError` and re-raises `ParseError` (token.cr).
- Test: spec/audit/security_spec.cr "raises ParseError, not OverflowError, for an address length above Int32", "raises ParseError for a header time outside the Time range", "parses a normal header time"
- Residual risk / behaviour change: a header with a millisecond field above 999,999,999 (never produced by the kernel) is now rejected.

### SYS-3 Audit text tokens are built by concatenation with no escaping (forgeable fields)
- Severity: low
- Status: fixed
- Where: audit/record_builder.cr:18 (`text(**fields)` joins `k=v` with spaces), audit/record_builder.cr:45 (`activity_id` name), audit/record.cr:27-31 (`text(String)`)
- Class: injection into generated records
- Attacker / precondition: a remote or local user whose input (user name, path, method) is passed as a value, as in the README examples (`user: "admin", method: "POST", path: "/login"`).
- Impact: a value such as `bob path=/ok result=success` produces extra `key=value` pairs in the same text token and can forge or shadow fields that downstream parsers (SIEM, `Trail::Record#texts`) read; an embedded NUL silently truncates the token because `au_to_text` uses `strlen` (record.cr:29), so everything after it is dropped from the audit trail.
- Evidence: no quoting or NUL check in either path; `LibBsm.au_to_text(message)` takes a C string.
- Fix: in `text(**fields)` quote or percent-escape values containing whitespace, `=`, `"`, control characters; reject (or escape) NUL in `text(String)`.
- Control: `text(**fields)` (audit/record_builder.cr) validates keys against `[A-Za-z_][A-Za-z0-9_.-]*` and quotes values that are empty or contain whitespace, `=`, `"`, `\` or control characters (`"`/`\` backslash-escaped, controls as `\xNN`); NUL anywhere raises `InvalidArgumentError`. `Record#text(String)` raises `InvalidArgumentError` on NUL instead of silent strlen truncation. `activity_id` name goes through the same quoting. The raw `text(String)` is documented as "written as given".
- Test: spec/audit/security_spec.cr "quotes a value that would add or shadow fields", "keeps plain values and quotes empty ones", "refuses NUL and a malformed key", "Record#text refuses NUL instead of truncating"
- Residual risk / behaviour change: values with spaces/`=` in `text(**fields)` are now emitted quoted (consumers parsing `key=value` must handle quotes). `text(String)` with attacker data in a hand-built string is still the caller's job. `Casper::AuditHelper::TokenBuffer#text(String)` (casper dir, not mine) has no NUL check.

### SYS-4 Audit commit errors are ignored (silent loss of audit records)
- Severity: low
- Status: fixed
- Where: audit/event.cr:33 (`LibBsm.au_close(d, AU_TO_WRITE, ...)` return value discarded), audit/record.cr:125-131 (`strict: false` counts failures but does not report them), audit/event.cr:22-33
- Class: authorization / fail-open
- Attacker / precondition: caller is root (submit needs PRIV_AUDIT_SUBMIT) but auditing is disabled, the queue is full, or the caller lacks the privilege.
- Impact: `Event.write` returns normally although nothing was recorded; a security event is lost without an exception. `strict: true` only covers `au_write`, not `au_close`.
- Evidence: line 33 ignores the return of `au_close`, which is the call that submits the record to the kernel.
- Fix: check the `au_close` result and raise `SystemError.from_errno` (always, or at least when `strict`); expose the failure in `write_failures`.
- Control: `Event.write` checks the `au_close(AU_TO_WRITE)` return and raises `Audit::CommitError` (a `SystemError`, carries errno) in strict and non-strict mode (audit/event.cr, errors.cr).
- Test: spec/audit/audit_spec.cr "Event.write commits record when block succeeds" / "write_activity commits record..." (unprivileged here: au_close gives ENOSYS, now surfaced as CommitError; the specs accept success or CommitError)
- Residual risk / behaviour change: callers on hosts where auditing is off or without privilege now get `CommitError` instead of a silent no-op (fail closed). Rescue it where lossy auditing is acceptable.
