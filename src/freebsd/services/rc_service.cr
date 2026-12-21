# The rc service control service: start, stop, restart, reload and query rc
# scripts by name, with allow-lists for services and actions. It runs rc
# scripts, so it is a root process, not a Capsicum one. See
# `services/rc_service/README.md`.
#
# ```
# require "freebsd/services/rc_service"
#
# server = FreeBSD::Services::RcService::Server.new(services: ["nginx", "php*"], actions: ["status", "restart"])
# ```
module FreeBSD::Services::RcService
end

require "./rc_service/api"
require "./rc_service/server"
