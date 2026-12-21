# services/pkg: security notes

Part of the library-wide [threat model and review](../../../../THREAT.md), which has the threat model and the shared controls. Usage is in the [README](README.md).

## Summary

5 findings: 2 mitigated, 3 open (residual risks). The libpkg paths were not run here (no root, no lockable pkg database); the logic is covered by pure and fake-backend specs.

| ID | Severity | Status | Finding |
|---|---|---|---|
| SP-1 | medium | open | Dependencies of an allowed package are installed whatever their names |
| SP-2 | medium | mitigated | Installing from a repository the policy does not allow |
| SP-3 | medium | mitigated | A client names something other than a package (option, path, glob) |
| SP-4 | low | open | A long install holds the service for every client |
| SP-5 | low | open | The target must be entered by the launcher; a chroot may be incomplete |

## Controls already in place

- `policy.cr` `Policy.new` defaults: no names, no repositories, `max_packages` 0, no operations: every rpc raises `Denied`.
- `policy.cr` `Policy#names!` validates every name (`[A-Za-z0-9_][A-Za-z0-9_.+-]*`, at most 200 bytes: no leading `-`, no `/`, `@`, glob characters, whitespace, NUL) *then* checks the whole list against the allow-list, and only then does the server call the backend: one denied name denies the call and nothing is installed.
- `policy.cr` `Policy#repositories!` requires every enabled repository to be on the list; the server checks it before `ensure_installed` and `update_catalog`.
- `api.cr` the API has no argument that is a path, a repository, a jail, a flag or a version: the only input is a name list. The match type is `Exact` (`Pkg.ensure`).
- `backend.cr` `LibpkgBackend` runs `Pkg.ensure` / `Pkg.init`, which remove the libpkg override variables from the environment (`PKG_*`, `SSL_*`, `REPOS_DIR`, `ABI`, ...; PKG-12 in [../../pkg/THREAT.md](../../pkg/THREAT.md)).
- `handler.cr` libpkg errors become `Failed(operation)`; the message goes to stderr only. Progress events carry the event kind, package name and counts, never libpkg's free text.
- `handler.cr` one request at a time (mutex): libpkg state is process-wide.
- `handler.cr` the target (jail or chroot) is fixed in the `Policy`, entered once with `enter_target!`; until then every request is `Denied("target")`.
- `api.cr` `Denied` and `LimitExceeded` are `benign: true` (privsep THREAT SVC-7): refusals do not spend the edge's `error_budget`/`error_rate`; `rate` and `max_in_flight` bound probing. `Invalid` and `Failed` still count. Name lists are `Array(String)`, decoded by the privsep codec (at most 65536 elements) and checked against `max_packages` before anything else.

## Findings

### SP-1 Dependencies of an allowed package are installed whatever their names
- Severity: medium
- Status: open
- Where: src/freebsd/services/pkg/handler.cr (`ensure_installed`), `Pkg.ensure` (`JobFlags::WithDeps`)
- Class: authorization / supply chain
- Attacker / precondition: a client that may install package `A`, where `A` depends on packages not on the allow-list (or a repository that later adds such a dependency).
- Impact: root runs the install and pre/post scripts of every dependency, from the allowed repositories. The allow-list does not cover them.
- Fix: none in the service without reimplementing the solver. Restrict `repositories` to a repository you control and review, and keep the allowed names to packages whose dependency tree you accept. A check of the solved job list against a second list before `apply` would close it (the jobs API exposes the plan; not done here).
- Residual risk: open. The service's value is that a client cannot pick arbitrary packages, not that the closure is bounded.

### SP-2 Installing from a repository the policy does not allow
- Severity: medium
- Status: mitigated
- Where: src/freebsd/services/pkg/policy.cr (`repositories!`), handler.cr
- Class: authorization
- Attacker / precondition: an extra enabled repository (a file added under `/usr/local/etc/pkg/repos`) that the policy does not name.
- Impact: libpkg considers every enabled repository when solving, so a name on the allow-list could be installed from the wrong one.
- Control: the server refuses to work (`Denied("repository")`) while any enabled repository is not on the list. The repository configuration itself is trusted root-owned configuration.
- Test: spec/services/pkg/server_spec.cr ("refuses to work while an enabled repository is not allowed").
- Residual risk: the check is on the enabled set at the time of the call, not enforced inside libpkg's solver.

### SP-3 A client names something other than a package (option, path, glob)
- Severity: medium
- Status: mitigated
- Where: src/freebsd/services/pkg/policy.cr (`names!`)
- Class: injection
- Impact: a name like `-y`, `../x`, `pkg*` or a file path could be read by libpkg as an option, a path or a pattern (the install match type is `Exact`, but the names are also passed to the database lookup).
- Control: strict name syntax before the allow-list, allow-list entries are config (not client input).
- Test: spec/services/pkg/policy_spec.cr ("refuses invalid names before the list is consulted").
- Residual risk: none known; a name that is valid but unknown fails in libpkg (`Failed`).

### SP-4 A long install holds the service for every client
- Severity: low
- Status: open
- Where: src/freebsd/services/pkg/handler.cr (`@lock`)
- Class: denial of service
- Impact: `ensure_installed` can run for many minutes (fetch, extract); other requests wait, and a client cannot cancel it. The client timeout only abandons the reply.
- Residual risk: open. The edge `Guard` bounds the number of calls, not their duration.

### SP-5 The target must be entered by the launcher; a chroot may be incomplete
- Severity: low
- Status: open
- Where: src/freebsd/services/pkg/handler.cr (`enter_target!`)
- Class: configuration
- Impact: a launcher that forgets `enter_target!` gets `Denied("target")` for every request (fail closed). A chroot that lacks what pkg scripts need makes installs fail or half-run; a chroot is also weaker than a jail (no separate process or network view; a root process can leave it).
- Residual risk: prefer a jail. The service does not set up the jail or chroot.
