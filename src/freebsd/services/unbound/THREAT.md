# services/unbound: security notes

Part of the library-wide [threat model and review](../../../../THREAT.md). Usage is in the [README](README.md). The wrapped code has its own notes in [unbound/THREAT.md](../../unbound/THREAT.md) (PKG-14 to PKG-16) and the shared controls in the root file (`SafeFS`, `AtomicFile`).

## Threat

The client is a less trusted process (a provisioning agent, a tenant-facing API) that may change a few DNS names in the host's resolver. Control commands (`local_data`, `reload`, `local_zone_remove`, `flush`, ...) can redirect or block any name the resolver serves, and `conf.d` is configuration of a root service. The service must let the client change only what it was given and must not turn the control socket or the directory into a general channel.

## Controls

- Default deny: no zone suffix, no record type means no command. `status`, `reload`, `persist` need their own switch (`status: true`, `reload: true`, a `persist_dir`).
- Every name is validated with `Record.fqdn` (strict whitelist) and normalized to a lower case fqdn before the suffix check; the check matches a whole label boundary (`lab.example` allows `x.lab.example`, not `notlab.example` or `lab.example.evil.com`). Names that do not validate are `Invalid`.
- Record data goes through the typed `Record` constructors for `A`, `AAAA`, `CNAME`, `NS`, `PTR`, `MX`, `TXT` (escaped); other types use the raw constructor (no quotes, line breaks, NUL, trailing backslash). `Control#command` rejects NUL, CR and LF in a command line, so a value cannot become a second control command (the reply of `list_local_data` is parsed back with `Record.parse`).
- `local_zone` types come from an enum and from an allow-list (`zone_types`, default `static` only): `always_null`, `always_nxdomain`, `deny` and `redirect` are denied unless configured.
- Limits: `max_ttl`, `max_records` (checked against unbound's live state, under a lock).
- `list_local_data` is filtered to the allowed suffixes, so config-defined data elsewhere is not visible.
- The client never sends file names or config text. `persist` builds the text from unbound's own state with `Zone#config_text`; the file name is the validated zone name plus `.conf` (no `/`, no `*`, at most 200 bytes), created in the descriptor handed over at construction with `SafeFS.replace_file`: exclusive temporary file, `fchmod`, `fsync`, `renameat`, never following a symlink.
- `persist`/`unpersist` only touch a regular file that starts with the library header (`NotManaged` otherwise), so an administrator's `lab.conf` or a planted symlink is neither overwritten nor deleted. An unchanged file is not rewritten.
- The control channel is a descriptor-relative `connectat(2)` (or a given connected socket), so the process needs no path access and runs in capability mode. The details of a control failure are logged by the service and the client only sees `Unreachable` or the declared `CommandFailed` (unbound's own `error ...` line).
- Every denied call is a handler error charged to the edge's `error_budget` / `error_rate`.
- **Typed wire, benign refusals.** Records, status and listings cross as `Privsep::Fields` types (`Array`, `Hash`): the old hand-made list encoding is gone. `Denied`, `Invalid`, `LimitExceeded`, `NoSuchZone` and `NotManaged` are *benign* (no error budget spent; rate and in-flight limits still apply). As a graph process it holds exactly two descriptors (`CAP_CONNECTAT` on the control directory; the conf.d directory with create/write/rename/unlink rights, narrowed with the `:renameat_source` / `:renameat_target` rights) and is in capability mode (spec: `unbound_launch_spec.cr`).

## Residual risks

### UNB-S1 Allowed zones can still break resolution for their names
- Severity: low
- Status: accepted
- Class: authorization scope
- Impact: a client allowed `example` (or `.`) can shadow any name below it, including names real users need. The suffix list is the policy: keep it to zones that belong to the client. A `.` suffix allows everything and should not be used for an untrusted client.

### UNB-S2 `persist` of a zone shared with other writers
- Severity: low
- Status: accepted
- Class: integrity
- Impact: `persist` writes what unbound holds for the zone at that moment, including records another writer (a config file, another service) put there. Live data that came from `unbound.conf` is written to `conf.d` too, and then exists twice (harmless, unbound merges identical data). One file per zone name; two services persisting the same zone overwrite each other (last wins).

### UNB-S3 Restart loses live data unless it was persisted, and a reload drops it
- Severity: info
- Status: accepted
- Class: availability
- Impact: `reload` (allowed only with `reload: true`) flushes live `local_data` that is not in the configuration. A client with both `reload` and no `persist` can undo its own and other clients' changes. Enable `reload` only for a client that also persists.

### UNB-S4 Raw record types are not checked against the type
- Severity: low
- Status: accepted
- Class: input validation
- Impact: for allowed types other than `A`, `AAAA`, `CNAME`, `NS`, `PTR`, `MX`, `TXT`, rdata is the raw string (quote, line break, NUL and trailing backslash are refused). unbound rejects data that is wrong for the type (`CommandFailed`); the lexer behaviour for exotic escape sequences was not run against a real unbound here (no root, no local_unbound). Keep `record_types` to the typed ones where possible.

### UNB-S5 Check-then-act on `max_records` and `NotManaged`
- Severity: info
- Status: accepted
- Class: race
- Impact: the count and the header check read state that another writer (outside this service) can change in between. Inside the service all state-changing commands hold one lock. A foreign writer replacing `lab.example.conf` between the header check and the rename wins the race; the rename then replaces its file. `conf.d` should be writable only by this service's user.

### UNB-S6 The control socket is all-or-nothing
- Severity: info
- Status: accepted
- Class: confinement
- Impact: a compromised service process holds `CAP_CONNECTAT` on the directory of the control socket and can send any control command (`stop`, `forward`, `local_zone` for any name) by speaking the protocol itself. The handler's limits protect the client-facing API, not the process itself. Open a directory that holds only the control socket, not `/var/run`, where possible (a dedicated `/var/run/unbound-control/` with a bind or a symlink-free layout), and run the service as a user that gets nothing else.
