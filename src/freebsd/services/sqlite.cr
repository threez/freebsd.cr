# Entry point for the SQLite service: a database in its own, Capsicum-confined
# process with an nvlist-only API.
#
# - `FreeBSD::Services::Sqlite::Api` — the declared service (`Api::Client` is
#   the typed client, `Api::Handler` the abstract server).
# - `FreeBSD::Services::Sqlite::Server` — the server: named statements (the
#   default) or ad-hoc SQL behind an authorizer, WAL, transactions, cursors.
# - `FreeBSD::Services::Sqlite::Client` — the client wrapper with Crystal
#   ergonomics (`query`, `scalar`, `transaction`).
#
# ```
# require "freebsd/services/sqlite"
#
# dir = FreeBSD::Capsicum.register_sqlite_dir("/var/db/app")
# config = FreeBSD::Services::Sqlite::Config.new(dir, "app.db")
# config.statements["notes"] = FreeBSD::Services::Sqlite::Statement.read("SELECT id, body FROM notes")
# FreeBSD::Capsicum.sandbox!
# service = FreeBSD::Services::Sqlite::Service.new { config }
# # per client edge: ->(edge : FreeBSD::Privsep::Edge) { service.handler(edge) }
# ```
#
# See the README for the protocol, the confinement and how to start it.
module FreeBSD::Services::Sqlite
  # True where the service can run (FreeBSD, DragonFly).
  SUPPORTED = {{ flag?(:freebsd) || flag?(:dragonfly) }}
end

require "./sqlite/value"
require "./sqlite/api"
require "./sqlite/config"
require "./sqlite/native"
require "./sqlite/connection"
require "./sqlite/core"
require "./sqlite/handler"
require "./sqlite/service"
require "./sqlite/client"
