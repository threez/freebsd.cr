# unbound: security notes

Part of the library-wide [threat model and review](../../../THREAT.md), which has the threat model, the shared controls (`SafeFS`, `AtomicFile`, fail-closed defaults) and the index of all findings. Usage is in the [README](README.md).

## Summary

3 findings: 3 fixed.

| ID | Severity | Status | Finding |
|---|---|---|---|
| PKG-14 | low | fixed | Raw `Unbound::Record.new` allows a backslash that breaks out of the single-quoted `local-data:` string |
| PKG-15 | low | fixed | `Unbound::Control` over TCP is plaintext unless a context is given, and the TLS client does no hostname check |
| PKG-16 | info | fixed | `Unbound::Config#option` accepts any server option, including file/code loading ones |

## Also affected

Findings recorded under another module that touch this one:

- CORE-4 (medium, fixed): `AtomicFile.write_if_changed`: symlink/hardlink/metadata handling, no O_EXCL, no fsync, TOCTOU (see [THREAT.md](../../../THREAT.md))

## Controls already in place

- unbound/record.cr:92-100 `Record.fqdn` is a strict anchored whitelist (`[A-Za-z0-9_*-]{1,63}` labels, 254 bytes max). It is used for every name and target, including PTR/CNAME/NS/MX/SOA targets.
- unbound/record.cr:25-26 type is `\A[A-Z0-9]+\z`. rdata rejects `'`, CR, LF, NUL. ttl must be >= 0. record.cr:102-106 A/AAAA go through `inet_pton` (names.cr:40-46) and a family check.
- unbound/record.cr:63-72,108-119 `Record.txt` escapes `"` and `\`, writes `'` as `\039`, and encodes every non-printable byte as `\DDD`. It limits each string to 255 bytes.
- unbound/config.cr:74-76 `check_value` rejects control characters, quotes and backslash. config.cr:98 option names are `\A[a-z0-9-]+\z`. config.cr:89 the access-control action is an enum whitelist. config.cr:13,36 forward and stub addresses are checked.
- unbound/control.cr:130-131 command lines reject NUL, CR and LF. Data lines also reject `\x04` (end-of-data). The wire protocol cannot be split into extra commands.
- unbound/control.cr:157,163 connect and read/write timeouts. unbound/zone.cr:67 type keyword comes from an enum. Zone names go through `fqdn`.

## Findings

### PKG-14 Raw `Unbound::Record.new` allows a backslash that breaks out of the single-quoted `local-data:` string
- Severity: low
- Status: fixed
- Where: unbound/record.cr:22-27 (raw constructor validates only `'`, CR, LF, NUL); unbound/zone.cr:68 (`local-data: '#{record}'`); unbound/record.cr:86 (`Record.parse` also uses the raw constructor).
- Class: injection into generated config (unbound.conf).
- Attacker / precondition: an untrusted value reaches the raw `Record.new(name, ttl, type, rdata)` or `Record.parse(line)` (for example a TXT/rdata from user input). The typed constructors (`a`, `aaaa`, `txt`, ...) are safe.
- Impact: an rdata ending in `\` renders `local-data: '... foo\'`. The config lexer treats `\'` as an escaped quote, so the string continues onto following lines, until a later `'`. Following directives (`local-data`, next zone, `forward-zone`) are swallowed or altered. The README claim "escaped, safe in config" (unbound/README.md:22) holds only for the typed `txt`. `Record` docs line 5 ("a rendered line can never break out of its config string") overstates it for the raw constructor.
- Evidence: record.cr:26 regex `['\n\r\x00]` does not include `\`. I did not run unbound to confirm the lexer's exact handling of `\'`; the behaviour is from unbound.conf(5)/lexer knowledge, so treat the lexer part as unverified. `escape_txt` (record.cr:108-119) escapes backslash, which is consistent with the lexer treating it as an escape.
- Fix: in the raw constructor reject `\` (or require it to be followed by a valid escape, never be the last character or precede `'`), and make `Record.parse` use a strict path.
- Control: unbound/record.cr: the raw `Record.new` (and so `Record.parse`) additionally rejects rdata that ends in an unpaired backslash (`Record.dangling_backslash?`: a backslash followed by any character is an escape pair and stays valid, which keeps `Record.txt` output and unbound's own `\"`/`\\`/`\039` output working); the class doc no longer over-claims and the README says the raw constructors only refuse quotes, line breaks, NUL and an unpaired trailing backslash.
- Test: spec/unbound/record_spec.cr "refuses an unpaired backslash that would escape the closing quote of local-data".
- Residual risk / behaviour change: the lexer behaviour of `\'` was not run against unbound; with `'` already rejected the trailing-backslash case was the only way to reach it. The raw constructor still does not validate rdata for the record type.

### PKG-15 `Unbound::Control` over TCP is plaintext unless a context is given, and the TLS client does no hostname check
- Severity: low
- Status: fixed
- Where: unbound/control.cr:160-169 (`TCPSocket` without TLS when `@tls` is nil; `hostname: nil` for the TLS socket), :61-67 (`tls_context`).
- Class: network/crypto.
- Attacker / precondition: the caller uses a `host@port` address (documented, control.cr:32-33). An on-path attacker, or a different server whose certificate chains to the configured `ca`.
- Impact: with no context the control protocol (`local_data`, `reload`, `local_zone_remove`, ...) is sent in clear text and unauthenticated, silently (fail-open default). With a context, `OpenSSL::SSL::Socket::Client.new(tcp, context, hostname: nil)` sets no expected host name, so any certificate signed by `ca` is accepted for any server (no hostname verification; chain verification only). I did not run it to confirm that Crystal skips host checks when `hostname` is nil; this is from reading the std-lib call, so unverified.
- Evidence: control.cr:164-168. No `verify_mode` or hostname is passed.
- Fix: refuse a TCP address without a `tls` context (raise `InvalidError`, or require an explicit `insecure: true`). Pass the host as `hostname:` (and keep `verify_mode = PEER`).
- Control: unbound/control.cr: a TCP address (`host@port`) without a TLS context raises `InvalidError` before connecting unless `insecure: true` is passed; with a context the client sets `verify_mode = PEER` and passes `hostname: host` to the TLS socket so the certificate must match the address. Docs in control.cr and unbound/README.md updated.
- Test: spec/unbound/control_spec.cr "raises ConnectionError when nothing listens" (TCP without context raises `InvalidError`; with `insecure: true` a refused connection raises `ConnectionError`).
- Residual risk / behaviour change: callers of `Control.new("host@port")` without a context must now pass `insecure: true` or a context. Hostname verification with a live TLS unbound server was not run (not available here).

### PKG-16 `Unbound::Config#option` accepts any server option, including file/code loading ones
- Severity: info
- Status: fixed
- Where: unbound/config.cr:97-103.
- Class: injection into generated config (by design, caller trusted).
- Impact: names are validated as `[a-z0-9-]+`, so `include`, `include-toplevel`, `chroot`, `username`, `directory`, `python-script`, `module-config`, `control-enable` are accepted and render a valid line. A caller that forwards untrusted option names gets config-level code execution (python module) or file inclusion.
- Fix: document it, or add a deny-list for `include*`, `python-*`, `chroot`, `directory`, `username`, `pidfile`, `*-file` options, or an allow-list.
- Control: unbound/config.cr `Config#option` doc now states that only the name shape is checked and that file/code loading options (`include`, `chroot`, `python-script`, `module-config`, `*-file`) render; README repeats it. No deny-list (callers are trusted, an allow-list would block legitimate options).
  Update (15.2.0): `Unbound::Config#option(name, value, *, unsafe = false)` (unbound/config.cr) raises `Unbound::UnsafeOptionError` (< InvalidError) for names in `UNSAFE_OPTIONS` (include, include-toplevel, module-config, python-script, dynlib-file, chroot, directory, username, pidfile, logfile, root-hints, trust-anchor, trusted-keys-file, domain-insecure, val-permissive-mode, tls-cert-bundle, tls-session-ticket-keys, shm-key: they load files/code, change identity/paths or weaken DNSSEC), for prefixes control-, tls-service-, ssl-service-, python-, dynlib-, dnstap-, cachedb-, redis-, and for suffixes -file, -files, -path, -pem, -key. The list is from my knowledge of unbound.conf(5): the man page is not installed on this host. `unsafe: true` allows them; typed builders unchanged. README updated.
- Test: n/a; update (15.2.0): spec/unbound/config_spec.cr "refuses options that load files or code unless unsafe: true", "still accepts ordinary options"
- Residual risk / behaviour change (15.2.0): BREAKING: callers passing any listed option via `option` must add `unsafe: true`. The list is a deny-list, so an unlisted future unbound option could still load files; with `unsafe: true` nothing is checked.
