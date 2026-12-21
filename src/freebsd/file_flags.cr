# Entry point for file flags: chflags(2), lchflags(2) and fchflags(2), the
# `schg`, `uchg`, `nodump`, … bits `chflags(1)` sets and `ls -lo` shows.
#
# Provides:
# - `FreeBSD::FileFlags.get` / `.set` / `.add` / `.remove` — flags of a
#   path (symlinks are not followed unless `follow: true`) or an open file, as `Flag`
# - `FreeBSD::FileFlags.modify` — chflags(1) syntax (`"uchg,nodump"`,
#   `"nouchg"`, octal) applied to the current flags
# - `FreeBSD::FileFlags.parse` / `Flag#to_s` — keywords to bits and back,
#   as strtofflags(3) and fflagstostr(3) do (pure Crystal)
# - `SecurelevelError` when a raised securelevel forbids the change
#
# ```
# require "freebsd/file_flags"
#
# FreeBSD::FileFlags.add("/data/important", :user_immutable) # uchg
# FreeBSD::FileFlags.get("/data/important").to_s             # => "uchg"
# FreeBSD::FileFlags.modify("/data/important", "nouchg,nodump")
# FreeBSD::FileFlags.add("/jails/base/etc", :sys_immutable) # schg, root
# ```
#
# The user flags (`uchg`, `uappnd`, `nodump`, …) can be changed by the
# owner; the system flags (`schg`, `sappnd`, `sunlnk`, `arch`) by root, and
# only at securelevel 0 or below. Not every file system keeps every flag.
module FreeBSD::FileFlags
  # True when running on a platform with chflags(2) (FreeBSD).
  SUPPORTED = {{ flag?(:freebsd) }}
end

require "./sysctl"
require "./file_flags/errors"
require "./file_flags/flag"
require "./file_flags/api"
