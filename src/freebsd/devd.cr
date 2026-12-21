# Entry point for devd(8) events: what the kernel reports through devctl(4)
# — devices attaching and detaching, interfaces changing link state, ZFS
# pool events, rctl rules with the `devctl` action, … — read from devd's
# client socket, like `cat /var/run/devd.pipe`.
#
# Provides:
# - `FreeBSD::Devd.open` — a `Connection` to devd's socket, with
#   `#receive`, `#each` (filtered by system / subsystem / type) and
#   `#channel` for fibers
# - `FreeBSD::Devd.listen` — open, yield matching events, close
# - `FreeBSD::Devd::Event` — a parsed notification (`!system=…`) or device
#   attach / detach / nomatch (`+`, `-`, `?`); `Event.parse`
# - `FreeBSD::Devd::RctlEvent` (`require "freebsd/devd/rctl"`) — rctl's `devctl` action, with the rule,
#   process, user and jail
#
# ```
# require "freebsd/devd"
#
# FreeBSD::Devd.listen(system: "IFNET", type: "LINK_UP") do |event|
#   puts "#{event.subsystem} is up"
# end
# ```
#
# devd must be running (it is by default). Reading needs no privileges
# beyond access to the socket (mode 0666 by default).
module FreeBSD::Devd
  # True when running on a platform with devd (FreeBSD).
  SUPPORTED = {{ flag?(:freebsd) }}
end

require "./devd/errors"
require "./devd/event"
require "./devd/connection"
