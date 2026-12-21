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
core = Svc::Core.new(config)       # opens the database, switches it to WAL
core.apply_migrations(["CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT NOT NULL, author TEXT)"])

# one session (Server) per client edge (see "Sessions")
a, b = UNIXSocket.pair(Socket::Type::SEQPACKET)
FreeBSD::Privsep::Edge.new(b, peer: "app", local: "db", dispatcher: Svc::Server.new(core)).start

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

> `Constraint`, `Busy` and `TimedOut` are declared `benign: true`: ordinary
> replies of a database client, they do not spend the edge's `error_budget`
> (rate and in-flight limits still apply). `Denied`, `NotFound`, `TooLarge`,
> `BadRequest`, `ReadOnly` and `SqlError` still count, so a client that probes
> is trapped.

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

## crystal-db driver

`require "freebsd/services/sqlite/db"` (needs the `db` shard) registers the
driver `freebsd-sqlite`, so code written against crystal-db (`DB.open`,
`query_each`, `transaction`, the pool) runs against the service instead of a
linked SQLite:

```crystal
require "freebsd/services/sqlite/db"

# one new connected SOCK_SEQPACKET socket per pooled connection
Svc::Driver.register("notes") { UNIXSocket.new("/var/run/notes.sock", Socket::Type::SEQPACKET) }

DB.open("freebsd-sqlite://notes?mode=named&max_pool_size=4") do |db|
  db.exec("add", "hello", "ann")                                  # named statement
  db.query_each("by_author", "ann") { |rs| puts rs.read(Int64, String) } # cursor: any size
end
```

- URI: `freebsd-sqlite://<connector>[?mode=sql|named][&peer=db][&local=name]`
  (`peer`/`local` are the edge names both sides agree on).
- `mode=sql` (default): the query text is ad-hoc SQL (the server needs
  `config.adhoc`; the authorizer applies). A reply over the cap raises
  `DB::Error`. `mode=named`: the query text is a statement name; queries use a
  cursor, `exec` runs write statements.
- Each pooled connection is one session of the service: set `max_pool_size`.
- Transactions go through `begin_tx`/`commit`/`rollback`; savepoints (nested
  transactions) are not supported. Arguments are positional; `Time` is stored
  as text like crystal-sqlite3 does. A lost peer raises `DB::ConnectionLost`
  (the pool replaces the connection).

## Sessions: one `Server` per client edge

A `Server` is one client's **session**: its transaction and its cursors. The
connections live in a shared `Core`. Privsep builds one handler per client
edge (per-edge factory, see the privsep README, "One handler per client"), so
sessions never see each other's transaction or cursors, and when an edge
closes (client exit or crash, trap, close) the session is rolled back, its
cursors closed and the write lock released (`on_edge_closed`). A call still
running when its edge closes cannot take a lock afterwards. The number of
sessions is the number of edges (a daemon's `max_clients`, the declared
graph).

`Service` ties it together: it opens the database **once, when first needed**
(the first edge, so after `cap_enter` and with the directory descriptor of
the `sqlite` directive), runs the migrations, and hands every edge a session:

```crystal
service = Svc::Service.new(migrations: ["CREATE TABLE ..."]) { config }
service.handler(edge)   # a Server for that edge
service.factory         # Proc(Edge, Server), for Privsep::Daemon
```

One `Server` on two edges is refused (it would share a session).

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

Both forms are exercised by `spec/services/sqlite_launch_spec.cr`.

- **As a process of a graph** (`Sandbox.define`; fixture
  `spec/services/fixtures/sqlite_graph.cr`):

  ```crystal
  SERVICE = Svc::Service.new(migrations: [...]) do
    config = Svc::Config.new(FreeBSD::Sandbox::Processes::Db.dir, "notes.db")
    config.statements = {...}
    config
  end

  FreeBSD::Sandbox.define do
    talks_to :db
    process :db do
      sqlite "dir", "/var/db/notes"      # opens the directory (WAL rights), registers it, installs the VFS
      serves Svc::Api, with: ->(edge : FreeBSD::Privsep::Edge) { SERVICE.handler(edge) }
    end
  end

  notes = Svc::Client.new(FreeBSD::Sandbox.db)
  ```

  The process enters capability mode; the database opens when its first edge
  is built, a session per client process (`talks_to :db` in several
  processes each get their own).
- **Standalone daemon** (`Privsep::Daemon`): open the directory
  (`Capsicum.register_sqlite_dir`), build the `Service`, `service.open`
  (fails at startup, not at the first client), then
  `Daemon.run(Svc::Api, service.factory, socket: "/var/db/notes/db.sock",
  allow_uids: [...], max_clients: 16)`. Each accepted client gets its own
  session. The spec runs the daemon in a `pdfork`ed process that entered
  capability mode after the socket was bound; `Svc::Client.new(Svc::Api::Client.connect(path))`
  is the client.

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
- `handler.cr` — `Server`: one session per edge: transactions, cursors, maintenance.
- `service.cr` — `Service`: the shared database, a session per edge.
- `client.cr` — `Client`, `Row`.
- `db.cr` — the crystal-db driver (`Driver`), required separately.

## Security

Threats considered, the controls in place and the residual risks: [THREAT.md](THREAT.md).
