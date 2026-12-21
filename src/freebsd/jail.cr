# Entry point for FreeBSD jail(2) bindings, built on libjail(3).
#
# Provides:
# - `FreeBSD::Jail.create` / `.find` / `.all` — create and look up jails
# - `FreeBSD::Jail.spec` / `.with` — the declarative DSL and ephemeral jails
#   (owning jail descriptors, FreeBSD 15)
# - `FreeBSD::Jail::Handle` — read (`#get`, `#[]`, `#to_h`), `#update` and
#   `#remove` a jail
# - `Handle#spawn` / `#run` / `#fork` / `#attach!` — run commands or Crystal
#   code inside a jail
# - `Handle#throttle` / `#unthrottle` — limit a jail's bandwidth (dummynet
#   pipes chosen by pf rules), CPU and disk I/O (rctl)
# - `FreeBSD::Jail.params` / `.describe` — the kernel's parameter catalogue
#   with types
#
# Parameters use the names and value syntax of `jail(8)` (`"host.hostname"`,
# `"allow.raw_sockets"`, `"ip4.addr"`, …); libjail resolves each name to its
# kernel type, so a misspelled name raises `UnknownParamError` before any
# jail is touched and kernel errors carry the kernel's own message.
#
# ```
# require "freebsd/jail"
#
# web = FreeBSD::Jail.create "web" do
#   path "/jails/web"
#   hostname "web.example.org"
#   ip4 "192.0.2.10"
# end
# web.hostname # => "web.example.org"
# FreeBSD::Jail.all.map(&.name)
# web.remove
# ```
module FreeBSD::Jail
  # True when running on a platform with libjail (FreeBSD).
  SUPPORTED = {{ flag?(:freebsd) }}
end

require "./rctl"
require "./mount"
require "./devfs"
require "./cpuset"
require "./net"
require "./mac"
require "./procstat"
require "./dummynet"
require "./pf"
require "./jail/errors"
require "./jail/lib_jail"
require "./jail/flags"
require "./jail/param_info"
require "./jail/param_list"
require "./jail/descriptor"
require "./jail/handle"
require "./jail/api"
require "./jail/process"
require "./jail/spec"
require "./jail/enter"
require "./jail/watch"
require "./jail/throttle"
require "./procstat/rctl" # Procstat::Process#rctl
require "./jail/rc"       # RC::Service in a jail (the rc module itself does not load jail)
require "./jail/kqueue"   # Kqueue#watch_jail (the kqueue module itself does not load jail)
