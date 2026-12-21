# FreeBSD::Services::Sqlite

A SQLite database in its **own process**, behind an nvlist-only API. The
service process holds the database through a directory descriptor opened
before `cap_enter` and runs in capability mode; clients never name a path and
never run SQL the operator did not allow. SQLite, a large parser, then runs
only in the confined process.

```crystal
require "freebsd/services/sqlite"

Svc = FreeBSD::Services::Sqlite

# before cap_enter: the directory descriptor with the rights a WAL database needs
dir = FreeBSD::Capsicum.register_sqlite_dir("/var/db/notes")

config = Svc::Config.new(dir, "notes.db")
config.statements = {
  "add"   => Svc::Statement.write("INSERT INTO notes (body, author) VALUES (:body, :author)"),
  "by"    => Svc::Statement.read("SELECT id, body FROM notes WHERE author = ?1", max_rows: 200),
  "count" => Svc::Statement.read("SELECT count(*) FROM notes"),
}

FreeBSD::Capsicum.sandbox!
server = Svc::Server.new(config)   # opens the database, switches it to WAL
server.apply_migrations(["CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT NOT NULL, author TEXT)"])

# serve one client per Server (see "Sessions")
a, b = UNIXSocket.pair(Socket::Type::SEQPACKET)
FreeBSD::Privsep::Edge.new(b, peer: "app", local: "db", dispatcher: server).start

# client side
db = Svc::Client.connect(a, peer: "db", local: "app")
db.execute("add", {"body" => "hello", "author" => "ann"}).last_insert_rowid # => 1
db.query("by", ["ann"]) { |row| puts row.string("body") }
db.scalar(Int64, "count")                                                    # => 1
db.transaction { |tx| tx.execute("add", {"body" => "two", "author" => "ann"}) }
```

## Two modes, one service

1. **Named statements** (the default, recommended). The server is configured
   with `name => SQL` (per statement: read or write, `max_rows`). Clients call
   `run(name, params)`. Arbitrary SQL is impossible; a name that is not
   configured is `NotFound`.
2. **Ad-hoc SQL** (`exec(sql, params)`), only when `config.adhoc` is set, and
   then behind an SQLite authorizer built from an allow-list
   (`Svc::AdHoc`): readable tables and columns, writable tables, DDL on or
   off, callable functions. Default is read-only. `ATTACH`, `DETACH`,
   `PRAGMA`, virtual tables, transaction control, savepoints and `VACUUM` are
   never allowed; `load_extension` is off at the connection. One statement
   per call.

An empty `Config` allows nothing: no statements, no ad-hoc SQL, no
maintenance commands.

## API

Typed client: `Api::Client`; ergonomic wrapper: `Client` (below).

| rpc | Arguments | Returns | Notes |
| --- | --- | --- | --- |
| `run` | `name`, `params` | `Result` | named statement |
| `exec` | `sql`, `params` | `Result` | ad-hoc, only if enabled |
| `open_cursor` | `name`, `params` | `Int64` | read statements only; pins a snapshot |
| `fetch` | `cursor`, `n` | `Result` | `more` is false after the last row; the cursor then closes |
| `close_cursor` | `cursor` | | |
| `begin_tx` | `mode` (`"read"` or `"write"`) | | `begin` is a Crystal keyword, hence the name |
| `commit`, `rollback` | | | |
| `user_version` | | `Int64` | `allow_user_version` |
| `checkpoint` | `mode` (`passive`, `full`, `restart`, `truncate`) | `Checkpoint` | `allow_checkpoint`; frame counts |
| `optimize` | | | `allow_optimize` |
| `integrity_check` | | `Bool` | `allow_integrity_check` |

`Params`: positional (`?1`..) or named (`:name`, `@name`, `$name`; a bare name
means `:name`). `Result`: `columns`, `rows` (arrays of values), `more`
(the reply was cut at the row or byte cap, or a cursor has rows left),
`changes` and `last_insert_rowid` (writes).

**Values** are `nil`, `Int64`, `Float64`, `String`, `Bytes`. On the wire a list
of values is an nvlist: the binary `t` holds one type tag per value
(null, integer, real, text, blob, text-with-NUL, empty blob), `v<i>` the
value (integers and the bits of a real as nvlist numbers, text as string,
blobs as binary). Rows are an nvlist array of such lists.

**Declared errors** (the client re-raises them as classes; none carries SQL
text or parameter values):

| Error | When |
| --- | --- |
| `Denied(what)` | not allowed: disabled command, authorizer refusal, a "read" statement that writes |
| `NotFound(name)` | no statement or cursor of that name |
| `Constraint(code, kind)` | UNIQUE/NOT NULL/CHECK/FOREIGN KEY/PRIMARY KEY; `code` is the SQLite extended code |
| `Busy` | write lock or database busy, or no free reader |
| `ReadOnly` | write in a read transaction |
| `TooLarge(what)` | value, SQL, parameters, row, cursors, WAL size above their caps |
| `TimedOut(what)` | `statement`, `transaction`, `cursor` limit |
| `BadRequest(reason)` | wrong parameter count, unknown parameter, unknown mode, no transaction |
| `SqlError(code, detail)` | anything else; `detail` (SQLite's message) only with `expose_errors` |

> Every handler error counts against the edge's `error_budget` (default 100,
> 10 per second): a client that is expected to hit constraint errors needs a
> larger budget on its edge. `Client.connect` sets one.

## Client wrapper

`Svc::Client` wraps `Api::Client`. Arguments are `nil`, an `Array`
(positional), a `Hash`/`NamedTuple` (named) or `Params`.

- `query(name, args) { |row| }`, `rows(name, args)`, `scalar(name, args)`,
  `scalar(Int64, name, args)`: raise `TruncatedError` when the server cut the
  reply (use `each`).
- `each(name, args, page: 100) { |row| }`: a cursor, any size.
- `execute(name, args) : Result` (changes, rowid), `exec(sql, args)`,
  `query_sql(sql, args) { }`.
- `transaction(:write | :read) { |tx| }`: commit on return, rollback on raise.
- `user_version`, `checkpoint(:passive)`, `optimize`, `integrity_check`.
- `Row`: `row["col"]`, `row[0]`, `string`, `int`, `float`, `bytes`, `to_h`.

## Sessions: one `Server` per client

The privsep dispatcher does not tell a handler which edge a call came from.
A `Server` instance is therefore the identity of one client: its transaction,
its cursors. Attach it to **one** edge (a second raises) and make the next
client's with `server.new_session`, which shares the connections. When the
edge closes, the session rolls back and closes its cursors.

Inside `Sandbox.define`, `serves Api, with: Handler` creates one handler for
all edges of the process; until `Privsep` hands handlers the calling edge, use
the service with one client per process (`talks_to` one peer) or run it as a
standalone daemon that accepts connections and calls `new_session`.

## Connections: one writer, a few readers

- One **writer** connection (read-write) for all sessions. SQLite has one
  writer at a time anyway; a session that holds a write transaction owns it,
  other writers wait up to `busy_timeout` and then get `Busy`.
- Up to `max_readers` **read-only** connections (`SQLITE_OPEN_READONLY` plus
  `PRAGMA query_only`) in a pool. A plain read takes one for the length of
  the call; a read transaction or a cursor pins one (a WAL snapshot) until it
  ends. A pinned reader never blocks the writer, the writer never blocks it.
- The number of connections is fixed by the configuration, not by the number
  of clients.

A read-only connection in WAL mode still needs write access to the `-shm`
file: SQLite opens it `O_RDWR` even for a read-only connection (unless the
URI says `readonly_shm`), so the directory descriptor keeps `:write`. The
service always opens the database on the writer first, so the WAL exists and
no read-only connection has to run recovery.

## WAL

WAL is the normal mode and is chosen by the server at open time
(`PRAGMA journal_mode=WAL`, then `synchronous`, `wal_autocheckpoint`,
`journal_size_limit` from the configuration). `PRAGMA` is never allowed to a
client, so none can change it.

- `wal_autocheckpoint` (default 1000 pages) keeps automatic checkpoints
  running; `journal_size_limit` (16 MiB) cuts the WAL file back after a reset.
- A reader that never ends (a read transaction or cursor of the service ends
  at its time limit, but a reader in **another process** is not ours) stops
  SQLite from resetting the log, so the WAL only grows. `max_wal_bytes` (64
  MiB) bounds it: before a write starts the service tries a `TRUNCATE`
  checkpoint (no waiting), and if the file is still above the limit the write
  fails with `TooLarge("wal")` until the reader is gone. Reads keep working.
- `checkpoint(mode)` (behind `allow_checkpoint`) returns `busy`, the frames in
  the log and the frames checkpointed.
- Crash recovery needs nothing special: after `SIGKILL` the next open of the
  database recovers the WAL; committed data is there, an unfinished
  transaction is not.
- Other processes may read the database while the service writes (they share
  the `-shm` file); the spec runs the `sqlite3` CLI and a second connection
  against the sandboxed service.

## Hardening of every connection

`SQLITE_DBCONFIG_DEFENSIVE` on, `trusted_schema` off, extension loading off,
FTS3 tokenizer off; `sqlite3_limit` caps (value/row length = `max_value_bytes`,
SQL length, columns, expression depth, compound selects, VDBE ops, function
arguments, LIKE pattern length, variables = `max_params`, trigger depth,
**attached databases = 0**); `sqlite3_hard_heap_limit64`; a statement time
limit through `sqlite3_progress_handler`; `busy_timeout`; `temp_store=MEMORY`
(no temp files: `open(2)` is forbidden in capability mode) and
`cell_size_check`.

## Confinement

The service process **runs in Capsicum capability mode**:

- the launcher opens the database directory with
  `Capsicum.register_sqlite_dir` before `cap_enter`; the descriptor carries
  only the rights a WAL database needs: `:read :write :create :fstat :seek
  :flock :mmap :fsync :ftruncate :unlinkat` (and whatever `Directory.open`
  adds to them);
- inside, the openat VFS routes SQLite's `open`, `access`, `stat`, `lstat`,
  `unlink` and the directory `fsync` to the `*at` forms beneath that
  descriptor with `O_RESOLVE_BENEATH`; locks (`fcntl` byte ranges), the `-shm`
  `mmap`, `ftruncate` and `fsync` then work on the descriptors it returned;
- no other path, no exec, no network, no `/dev/zfs`: nothing is needed.

Measured by dropping one right at a time (`exact_rights`): `:read`, `:write`,
`:create`, `:fstat`, `:seek`, `:flock`, `:mmap`, `:fsync`, `:ftruncate` and
`:unlinkat` are each required (the database fails to open, migrate or write
without them); `:lookup` and `:fcntl` were not needed explicitly.

What is not available in capability mode, and what that means:

- a database name must be a plain file name in the directory (`../x` is
  refused by the configuration check and by `O_RESOLVE_BENEATH`);
- `getcwd` is forbidden, so paths are absolute and resolved lexically;
- `/dev/urandom` cannot be opened: SQLite falls back to a clock-based seed, so
  `random()`/`randomblob()` are **not** secure and are not in the default
  function allow-list;
- a single multi-row statement whose statement journal outgrows SQLite's
  in-memory limit (64 KiB) would have to spill to a temp file; that open is
  refused, so such a statement can fail with `SqlError` (not exercised by
  the specs).

A root-owned service additionally drops privileges with `user`, as any
`Sandbox.define` process does; this is untested here (no root).

## How to start it

The in-process / socketpair form is covered by the specs; the two forms below
are the intended wiring and are not exercised by a spec yet.

- **As a process of a graph** (`Sandbox.define`):
  `sqlite "db", "/var/db/notes"` opens and registers the directory; inside
  `process :db do … end` declare `serves Svc::Api, with: NotesDb` where
  `NotesDb < Svc::Server` has an argument-less `initialize` that builds the
  `Config` from `FreeBSD::Sandbox.db` (the directory) and calls `super`.
  `Handler.new` runs after `cap_enter`.
- **Standalone**: open the directory, `sandbox!`, `Server.new(config)`, then
  for every accepted connection
  `Privsep::Edge.new(sock, peer:, local: "db", dispatcher: server.new_session).start`.

Run migrations before serving: `server.apply_migrations([sql1, sql2, …])`
runs each script once, in order, in a transaction that also sets
`PRAGMA user_version` (migration *i* sets it to *i*).

## Limits (`Config`)

`max_reply_bytes` 512 KiB (must stay below privsep's 1 MiB `max_frame`),
`max_value_bytes` 256 KiB, `max_sql_length` 8192, `max_columns` 64,
`max_params` 100, `max_cursors` 4 per client, `max_readers` 4,
`statement_timeout` 1 s, `transaction_timeout` 5 s, `cursor_timeout` 5 s,
`maintenance_timeout` 5 s, `busy_timeout` 250 ms, `hard_heap_limit` 128 MiB,
`wal_autocheckpoint` 1000, `journal_size_limit` 16 MiB, `max_wal_bytes` 64
MiB, `synchronous` `normal`.

All SQLite calls block the whole (single-threaded) process: while a statement
runs, nothing else is served. `statement_timeout` is what bounds that.

## What's here

- `api.cr` — the `Privsep.service` declaration.
- `value.cr` — `Value`, `Params`, `Result`, `Checkpoint`, the nvlist encoding.
- `config.cr` — `Config`, `Statement`, `AdHoc`, launcher-side errors.
- `native.cr` — the SQLite C API, resolved with `dlsym` (the `crystal-sqlite3`
  shard declares the same symbols with other types, and Crystal rejects two
  signatures for one symbol; this keeps both usable in one program).
- `connection.cr` — a hardened connection, the authorizer, statements, error mapping.
- `core.cr` — writer, reader pool, write lock, WAL guard, migrations, janitor.
- `handler.cr` — `Server`: sessions, transactions, cursors, maintenance.
- `client.cr` — `Client`, `Row`.

## Security

Threats considered, the controls in place and the residual risks: [THREAT.md](THREAT.md).
