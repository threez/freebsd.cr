# Service processes with an nvlist-only API (the libcasper model): each
# domain is a privsep service that runs in its own process, either started by
# `Sandbox.define` (sandboxed, or `sandbox false` for the few that need exec,
# /dev/zfs or the network) or as a standalone daemon (`Privsep::Daemon`).
#
# Every service denies everything until its Handler is constructed with
# allow-lists. Require them one by one (`require "freebsd/services/zfs"`) or
# all at once:
#
# ```
# require "freebsd/services"
# ```
#
# See each service's README and THREAT.md under `src/freebsd/services/`.
require "./services/archive"
require "./services/release"
require "./services/cloud_init"
require "./services/rc_conf"
require "./services/rc_service"
require "./services/host"
require "./services/unbound"
require "./services/zfs"
require "./services/zfs_filesystem"
require "./services/pkg"
require "./services/sqlite"
require "./services/switch"
require "./services/pf"
require "./services/console"
require "./services/bhyve"
require "./services/mount"
require "./services/files"
require "./services/accounts"
require "./services/jail"
