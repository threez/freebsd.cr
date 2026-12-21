require "../../privsep"
require "./value"

# The wire API of the SQLite service. `Api::Client` is the typed client,
# `Api::Handler` the abstract server (implemented by `Server`).
#
# Nothing here takes a path: the database is the directory descriptor the
# service was started with. Rows travel as nvlists (see `ValueCodec`).
FreeBSD::Privsep.service FreeBSD::Services::Sqlite::Api do
  # Run the named statement the server was configured with.
  rpc run(name : String, params : FreeBSD::Services::Sqlite::Params), returns: FreeBSD::Services::Sqlite::Result
  # Run ad-hoc SQL (only when the server enabled it; behind the authorizer).
  rpc exec(sql : String, params : FreeBSD::Services::Sqlite::Params), returns: FreeBSD::Services::Sqlite::Result
  # Start a cursor on a named read statement; returns its id.
  rpc open_cursor(name : String, params : FreeBSD::Services::Sqlite::Params), returns: Int64
  # The next `n` rows of a cursor (`Result#more` is false after the last).
  rpc fetch(cursor : Int64, n : Int32), returns: FreeBSD::Services::Sqlite::Result
  rpc close_cursor(cursor : Int64)
  # `"read"` pins a snapshot (a reader connection), `"write"` takes the write lock.
  rpc begin_tx(mode : String)
  rpc commit
  rpc rollback
  # `PRAGMA user_version` (the migration level), as an unsigned 32-bit number.
  rpc user_version, returns: Int64
  # WAL checkpoint; `mode` is `passive`, `full`, `restart` or `truncate`.
  rpc checkpoint(mode : String), returns: FreeBSD::Services::Sqlite::Checkpoint
  rpc optimize
  # `PRAGMA integrity_check`: true when the database is fine.
  rpc integrity_check, returns: Bool

  # The request is not allowed by the server's configuration (unknown or
  # disabled command, a statement the authorizer refuses, a write in a
  # read-only context). `what` is a short category, never SQL text.
  error Denied, what : String
  # No statement or cursor of that name.
  error NotFound, name : String
  # A UNIQUE/NOT NULL/CHECK/FOREIGN KEY/PRIMARY KEY constraint failed. `code`
  # is the SQLite extended result code, `kind` one of unique, primary_key,
  # not_null, check, foreign_key, other.
  error Constraint, code : Int32, kind : String, benign: true
  # The database or the write lock is busy; try again.
  error Busy, benign: true
  error ReadOnly
  # A value, a reply, a SQL text or a count exceeds a configured cap.
  error TooLarge, what : String
  # `what` is statement, transaction or cursor.
  error TimedOut, what : String, benign: true
  # A malformed request (wrong number of parameters, unknown parameter name,
  # unknown mode, no such transaction, ...). `reason` is a fixed phrase.
  error BadRequest, reason : String
  # Any other SQLite error. `detail` is the SQLite message only when the
  # server was started with `expose_errors`, otherwise nil.
  error SqlError, code : Int32, detail : String?
end
