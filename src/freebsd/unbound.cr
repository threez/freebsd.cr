# Entry point for Unbound, the resolver behind FreeBSD's local_unbound(8):
# rendering its configuration and driving it over the remote-control
# socket, like local-unbound-control(8).
#
# Provides:
# - `FreeBSD::Unbound::Record` — A/AAAA/PTR/CNAME/TXT/NS/MX/SOA records
# - `FreeBSD::Unbound::Config` — `unbound.conf` text (server clause, local
#   zones, forward and stub zones)
# - `FreeBSD::Unbound::Zone` — a local zone with its records, applied live
#   (`#apply`) and written durably (`#persist`) from the same data
# - `FreeBSD::Unbound::Control` — the control protocol (`local_data`,
#   `local_zone`, `reload`, `status`, `list_local_data`, …)
# - `FreeBSD::Unbound.reverse_name` / `.ptr_zone` — in-addr.arpa / ip6.arpa
#
# ```
# require "freebsd/unbound"
#
# alias Unb = FreeBSD::Unbound
# zone = Unb::Zone.new("lab.example", Unb::ZoneType::Static)
# zone << Unb::Record.a("web.lab.example", "10.0.0.5")
# zone.persist("/var/unbound/conf.d/lab.conf")
# zone.apply(Unb::Control.new) # like local-unbound-control local_data ...
# ```
#
# Pure Crystal; rendering needs no running resolver and works anywhere.
# `Control` talks to a running unbound (`service local_unbound onestart`).
module FreeBSD::Unbound
  # Pure Crystal, no FreeBSD library involved; true on FreeBSD, where
  # local_unbound(8) is part of the base system.
  SUPPORTED = {{ flag?(:freebsd) }}
end

require "socket"
require "../freebsd/atomic_file"
require "./unbound/errors"
require "./unbound/names"
require "./unbound/record"
require "./unbound/zone"
require "./unbound/config"
require "./unbound/control"
