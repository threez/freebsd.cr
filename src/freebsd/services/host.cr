# Read-only host statistics as a privsep service: memory, swap, CPU
# counters, load, uptime, disk counters, kernel memory zones and per-process
# usage over a narrow nvlist API, with allow-lists in the handler.
# See `services/host/README.md`.
require "./host/api"
require "./host/handler"
