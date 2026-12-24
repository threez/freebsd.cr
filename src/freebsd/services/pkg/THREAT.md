# services/pkg: security notes

Part of the library-wide [threat model and review](../../../../THREAT.md), which has the threat model and the shared controls. Usage is in the [README](README.md).

## Summary

7 findings: 4 mitigated, 3 open (residual risks). The policy and server logic is covered by pure and fake-backend specs; the libpkg paths (`explicit`, `remove`, `autoremove`, `install_url`) were run once as root in the test VM (see SP-6, SP-7).

| ID | Severity | Status | Finding |
|---|---|---|---|
| SP-1 | medium | open | Dependencies of an allowed package are installed whatever their names |
| SP-2 | medium | mitigated | Installing from a repository the policy does not allow |
| SP-3 | medium | mitigated | A client names something other than a package (option, path, glob) |
| SP-4 | low | open | A long install holds the service for every client |
| SP-5 | low | open | The target must be entered by the launcher; a chroot may be incomplete |
| SP-6 | high | mitigated | `install_url` makes root install a file from the network |
| SP-7 | medium | mitigated | A repository without a signature |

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

### SP-6 `install_url` makes root install a file from the network
- Severity: high
- Status: mitigated
- Where: src/freebsd/services/pkg/policy.cr (`url!`, `clean_url?`), backend.cr (`install_url`)
- Class: supply chain / SSRF
- Attacker / precondition: a client that may call `install_url`, or a network position between the service and the URL's host.
- Impact: a package runs install scripts as root. An arbitrary URL would be an arbitrary root install and a way to make root request internal addresses.
- Control: the operation is off by default; the URL must be `https://`, below a configured prefix and made of plain characters; every redirect must stay `https`; the caller pins a SHA-256 that is verified before the file is renamed into place; the size and time are capped; the package name read from the archive must be on the allow-list *before* libpkg adds it; the download directory is fresh, mode 0700, and removed afterwards.
- Test: spec/services/pkg/policy_spec.cr ("#url!"), spec/services/pkg/server_spec.cr ("installs a URL below a prefix with a matching digest"); run once against pkg.FreeBSD.org in the test VM (wrong digest, size cap and refused name install nothing, a good file installs, no directory is left).
- Residual risk: the digest is chosen by the caller, so the prefix list is what decides whose files may be installed; a prefix should be a location the operator controls. A redirect may leave the prefix's host (it must only stay `https`), which does not matter for integrity (the digest is pinned) but lets the service request that host. libpkg adds the package's dependencies from the enabled repositories (SP-1).

### SP-7 A repository without a signature
- Severity: medium
- Status: mitigated
- Where: src/freebsd/services/pkg/policy.cr (`signatures!`), handler.cr
- Class: supply chain
- Attacker / precondition: an enabled repository configured with `signature_type: none` (the pkgbase script does this), reachable by an attacker on the network path.
- Impact: unsigned catalogs and packages can be replaced in transit; TLS is then the only check.
- Control: the server refuses `ensure_installed`, `update_catalog` and `install_url` (`Denied("signature")`) while an enabled repository without a signature is not listed in `unsigned_repositories`. The default list is empty.
- Test: spec/services/pkg/server_spec.cr ("refuses a repository without a signature unless it is listed").
- Residual risk: listing a repository accepts it for every operation; the check reads the configuration at the time of the call.
