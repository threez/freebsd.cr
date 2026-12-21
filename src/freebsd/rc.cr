# Entry point for rc.conf and rc services: what sysrc(8) and service(8)
# do, without running them.
#
# Provides:
# - `FreeBSD::RC::Conf` — read and write rc.conf files and rc.conf.d
#   files with sysrc semantics (`get`, `set`, `delete`, `enabled?`), also
#   under a root prefix (a jail's path, a mounted disk)
# - `FreeBSD::RC::Service` — run an rc script (`exists?`, `enabled?`,
#   `running?`, `start`/`stop`/`restart`/`reload` and the `one*` forms),
#   optionally inside a jail or a chroot, with typed errors
#
# ```
# require "freebsd/rc"
#
# FreeBSD::RC::Conf.set("sshd_enable", "YES") # => true when it changed
# FreeBSD::RC::Conf.set("ifconfig_em0", "DHCP", root: "/jails/web")
# FreeBSD::RC::Conf.enabled?("sshd") # => true
#
# cron = FreeBSD::RC::Service.new("cron")
# cron.restart(force: !cron.enabled?) # service cron restart / onerestart
# cron.running?
# ```
#
# rc.conf files are never evaluated by a shell: only `NAME="value"` lines
# and comments are understood. Writing needs file access only; running
# services needs root.
module FreeBSD::RC
  # True when running on FreeBSD (parsing and writing work anywhere, the
  # rc scripts only exist on FreeBSD).
  SUPPORTED = {{ flag?(:freebsd) }}
end

require "./safe_fs"
require "./atomic_file"
require "./rc/errors"
require "./rc/conf"
require "./rc/service"
