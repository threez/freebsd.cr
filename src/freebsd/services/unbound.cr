# Control of a local unbound(8) as a privsep service: local zones and data
# over the remote-control socket, persisted to conf.d through a directory
# descriptor, with allow-lists in the handler. See `services/unbound/README.md`.
require "./unbound/api"
require "./unbound/handler"
