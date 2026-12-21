# services/sqlite: security notes

Part of the library-wide [threat model and review](../../../../THREAT.md), which has the threat model, the shared controls (`SafeFS`, `AtomicFile`, fail-closed defaults) and the index of all findings. Usage is in the [README](README.md).

## Summary

What the service protects: the database file and everything else the host has, from a **compromised client of the service** (the part of the program that parses untrusted input and talks to the database), and the rest of the system from SQLite itself.

| ID | Severity | Status | Finding |
|---|---|---|---|
| SQL-1 | medium | fixed | One handler shared by several edges would share one transaction and its cursors between clients |
| SQL-2 | medium | residual | Every SQLite call blocks the whole single-threaded service process; a slow statement stalls all clients until the time limit |
| SQL-3 | medium | fixed | The authorizer reports no action for `VACUUM`, so an allow-list built on actions let it through |
| SQL-4 | low | fixed | A function denied by the authorizer fails with a generic error code, not `SQLITE_AUTH`, and surfaced as `SqlError` |
| SQL-5 | medium | fixed | A reader outside the service (or a service cursor) that never ends keeps SQLite from resetting the WAL, which then grows without bound |
| SQL-6 | low | residual | In capability mode SQLite cannot open `/dev/urandom`: `random()`/`randomblob()` are predictable |
| SQL-7 | low | residual | A statement whose statement journal outgrows SQLite's 64 KiB in-memory limit needs a temp file and fails in capability mode |
| SQL-8 | low | fixed | Constraint and busy errors counted against the privsep `error_budget`, trapping honest clients |
| SQL-9 | low | fixed | Oversize counts in a request would reach the allocator before any cap applied |

## Threat model

The client of the service may be fully compromised (a bug in a parser, a template injection in the web part). It talks to the service over a privsep edge (a `SOCK_SEQPACKET` socket pair) and can:

- call the commands that are configured, with any parameters, as often as the edge allows;
- hold a write transaction, a read snapshot or a cursor and not give it back;
- flood the service with calls, with big values or with statements that run long;
- probe: unknown statement names, error replies, timing, to learn the schema or data it should not see;
- disconnect at any moment, in the middle of a transaction.

It cannot: name a path, open a file, load an extension, attach another database, change a PRAGMA, run SQL that was not configured (named mode), or see the SQL text or another client's transaction. It never holds a SQLite handle.

Out of scope: a compromised service process (it is the confined one: Capsicum limits it to the database directory), an attacker with write access to the database directory (they own the data), a malicious *operator* configuration (statements are trusted SQL).

## Controls already in place

- Default deny: `Config.new` allows no statement, no ad-hoc SQL, no checkpoint/optimize/integrity check/user_version. Each is behind its own flag. (`config.cr`, `handler.cr`)
- Named statements: clients pick a name. A statement configured as read that is not read-only (`sqlite3_stmt_readonly`) is refused (`Denied("write")`), also inside a write transaction, so a misconfigured "read" cannot write. Read statements run on read-only connections. (`handler.cr` `execute`, `open_cursor`)
- Ad-hoc SQL runs behind `sqlite3_set_authorizer`, installed only while the statement is prepared: allow-list of tables, columns, functions, writable tables, DDL on or off; `ATTACH`, `DETACH`, `PRAGMA`, virtual tables, `TRANSACTION`, `SAVEPOINT` and every action a later SQLite adds are denied; a statement for which the authorizer saw no action (`VACUUM`) is denied; one statement per call; length cap. A CTE or subquery read (no database name) is not a stored table and is allowed, what it reads is authorized on its own. Reading `sqlite_master` needs `ddl`. (`connection.cr` `Policy`, `prepare`)
- Injection: values are only ever bound (`sqlite3_bind_*`); a parameter never becomes SQL. Parameter count, names and sizes are checked.
- Connection hardening: `DBCONFIG_DEFENSIVE`, `trusted_schema` off, extension loading off, FTS3 tokenizer off, `sqlite3_limit` caps (length, SQL length, columns, expression depth, compound selects, VDBE ops, function arguments, LIKE pattern, variables, trigger depth, attached = 0), `hard_heap_limit64`, `temp_store=MEMORY`, `cell_size_check`, `query_only` plus `SQLITE_OPEN_READONLY` on read connections. The journal mode is set by the server; no client can run `PRAGMA`.
- Time: `sqlite3_progress_handler` interrupts a statement at `statement_timeout`; transactions and cursors end at their limits, enforced by a janitor fiber (rollback, close, and a one-shot `TimedOut` for the client's next call); a client that disconnects has its session rolled back and its cursors closed.
- Replies: `max_rows` per statement, `max_reply_bytes` per reply (below privsep's 1 MiB frame), `max_value_bytes` per parameter and per stored value, a row larger than the reply cap is `TooLarge`; a write cut short by the row cap is `TooLarge("rows")` (the statement is rolled back, never half-applied and acknowledged).
- Fixed resources: one writer, at most `max_readers` readers, `max_cursors` per client, one transaction per client. A client cannot make the service open files or allocate without bound.
- WAL: `max_wal_bytes` refuses writes while an endless reader keeps the log large (after a `TRUNCATE` checkpoint attempt); `wal_autocheckpoint` and `journal_size_limit` are set from the configuration.
- Errors: only declared error classes with fixed fields; SQL text, parameters and SQLite messages never cross the wire unless `expose_errors` is set (and then only SQLite's message, in `SqlError#detail`).
- Confinement: the process runs in Capsicum capability mode with one directory descriptor (rights: read, write, create, fstat, seek, flock, mmap, fsync, ftruncate, unlinkat); paths are resolved with `O_RESOLVE_BENEATH`. Nothing else is reachable. The specs run the whole command set, WAL, crash recovery and a second process after `cap_enter`.
- Wire: values are decoded by the type-checking `PullParser`; counts are capped at 4096 values; privsep traps malformed frames.

## Findings

### SQL-1 One handler for several edges shares a session
- Severity: medium
- Status: fixed
- With one handler for all edges the calls of two clients cannot be told apart, so a transaction or cursor opened by one would be visible to (and committable by) the other.
- Fix: privsep builds one `Server` (a session) per edge through a per-edge factory (`Service#handler`, `Service#factory`; privsep SVC-10); the connections are shared in `Core`. `on_edge_closed` ends the session: transaction rolled back, cursors closed, write lock released. A call that was waiting for the write lock when its edge closed finds the session ended and gives the lock back. A `Server` attached to a second edge raises. Sessions are bounded by the number of edges (`max_clients`, declared graph).
- Test: spec/services/sqlite_launch_spec.cr (graph with two client processes, daemon with a disconnecting client), spec/services/sqlite_spec.cr "does not let one session serve two edges".

### SQL-2 A slow statement stalls every client
- Severity: medium
- Status: residual
- Crystal here is single-threaded (`-D without_mt`, needed for `pdfork`); `sqlite3_step` does not yield. While one statement runs, no other call is served, so a hostile client that finds an expensive allowed statement can hold the service for `statement_timeout` per call (default 1 s), up to the edge's rate.
- Mitigation: the progress-handler time limit; the privsep `rate` limit on the edge; named statements chosen by the operator; `maintenance_timeout` for checkpoint and `integrity_check` (5 s). Residual: a deployment should set a rate limit on the edge and keep the statement timeout small.

### SQL-3 VACUUM is invisible to the authorizer
- Severity: medium
- Status: fixed
- `sqlite3_set_authorizer` is not called for `VACUUM` (it would rewrite the whole database and needs temp files). An allow-list of actions alone would have allowed it when writes were enabled.
- Fix: the policy counts the actions SQLite reports; a statement with none is denied. Spec: `VACUUM` is denied with writes and DDL allowed.

### SQL-4 A denied function is a generic error
- Severity: low
- Status: fixed
- Denying `FUNCTION` makes `prepare` fail with `SQLITE_ERROR` ("not authorized to use function"), so the client got `SqlError` instead of `Denied`.
- Fix: the policy remembers it denied something; `prepare` maps any failure after a denial to `Denied("sql")`.

### SQL-5 An endless reader makes the WAL grow
- Severity: medium
- Status: fixed
- A read snapshot (a transaction or cursor of the service, or a reader in another process) prevents the checkpoint from completing a reset; with writes going on, `-wal` only grows and fills the disk.
- Fix: the service's own snapshots end at their time limits. For outside readers `max_wal_bytes` stops new writes (`TooLarge("wal")`) after a `TRUNCATE` checkpoint attempt (no waiting) fails to shrink the file; the next write after the reader leaves succeeds. Spec: a pinned read transaction, writes refused, then recovered. Reads are never refused.

### SQL-6 No entropy in capability mode
- Severity: low
- Status: residual
- SQLite seeds its PRNG from `/dev/urandom`; `open(2)` is forbidden after `cap_enter`, so the unix VFS falls back to a clock-and-pid seed. `random()` and `randomblob()` are predictable.
- Mitigation: neither is in the default function allow-list; do not generate secrets in SQL, pass them as parameters. Residual for operators who add them to `functions` or use them in named statements.

### SQL-7 Statement journal spill needs a temp file
- Severity: low
- Status: residual
- A single statement that changes many rows can need a statement journal larger than the in-memory limit; spilling opens a temp file, which fails in capability mode (`SqlError`, the statement is rolled back). `temp_store=MEMORY` covers sorters, temp tables and indices but not this. Not exercised by the specs. Mitigation: row caps and statement design; the failure is closed (nothing is half-written).

### SQL-8 Constraint errors counted against the edge's error budget
- Severity: low
- Status: fixed
- Privsep traps an edge whose peer causes more than `error_budget` handler errors (default 100, 10 per second). A constraint violation, `Busy` or an expired transaction is an ordinary reply for a database client; counting it trapped honest clients (in a graph that kills the process group), and the old workaround was a huge budget on every edge, which also removed the flood control for real misuse.
- Fix: `Constraint`, `Busy` and `TimedOut` are declared `benign: true` and are free; `Denied`, `NotFound`, `TooLarge`, `BadRequest`, `ReadOnly` and `SqlError` still count, so probing is still trapped. Residual (privsep SVC-7): a client can cause benign errors as fast as the edge's `rate` and `max_in_flight` allow, each costing a statement attempt (bounded by `statement_timeout`, `busy_timeout`): set a `rate` on the edge. `Client.connect` no longer needs a raised budget.
- Test: spec/services/sqlite_launch_spec.cr (300 busy replies on a default-limit edge, the edge survives).

### SQL-9 Counts in requests
- Severity: low
- Status: fixed
- `Params` and `Result` decoding rejects more than 4096 values before allocating; the rpc layer already caps the frame at 1 MiB. A request over the cap is a protocol violation (the edge traps); the client wrapper refuses it first (`ArgumentError`).

## Residual risks

- SQLite is a large parser and engine. It now runs only in the confined process, with the hardening above, but a memory-safety bug in it (in SQL parsing, the VDBE or the WAL code) would give an attacker control of the service process: the database directory, the edge to its clients and whatever the process may do in capability mode (nothing else). Keep libsqlite3 updated (`pkg upgrade sqlite3`).
- Named statements are trusted. An operator who writes a statement that returns a secret column to every client leaks it; the service only enforces what was configured.
- Ad-hoc mode is a larger surface than named mode: the authorizer is a deny-by-default filter over SQLite's action codes, but expression-level tricks (a function the operator allowed, a view or trigger defined in the database that does more than the client's own statement would) are only as safe as the schema. Triggers and views fire inside the authorizer's view of the statement, and `trusted_schema` is off, which stops schema-defined functions from being called by untrusted SQL.
- Timing and error side channels (existence of a row, constraint kind, statement duration) are visible to the client by design.
- Disk usage: `max_wal_bytes` bounds the WAL, nothing bounds the database file itself; set `PRAGMA max_page_count` in a migration if that matters.
- Not tested here: running the service as root with a privilege drop (`fchown` of new WAL files as root, `user`/`chroot`), a ZFS or NFS directory (locking), a second service process on the same database.
