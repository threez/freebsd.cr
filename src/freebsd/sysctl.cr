# Entry point for sysctl(3): the kernel's state and tunables, typed, like
# sysctl(8).
#
# Provides:
# - `FreeBSD::Sysctl.get` / `.get?` — a value decoded by its kind (integers,
#   integer arrays, strings, raw bytes); `.get_i64`, `.get_u64`,
#   `.get_string`, `.get_bytes` and their `?` forms
# - `FreeBSD::Sysctl.set` — writes, checked against the OID's kind and range
# - `FreeBSD::Sysctl.oid` — metadata: kind, format, flags, description, label
# - `FreeBSD::Sysctl.each` / `.list` / `.children` — walk a subtree
# - `FreeBSD::Sysctl.time`, `.clockinfo`, `.loadavg` — common structs
#
# ```
# require "freebsd/sysctl"
#
# FreeBSD::Sysctl.get("kern.ostype")  # => "FreeBSD"
# FreeBSD::Sysctl.get_i64("hw.ncpu")  # => 8
# FreeBSD::Sysctl.get("kern.cp_time") # => [1234, 0, 567, 89, 98765] (Array(Int64))
# FreeBSD::Sysctl.oid("kern.maxproc").description
# FreeBSD::Sysctl.each("kern.ipc") { |oid| puts "#{oid.name}: #{oid.value?}" }
# FreeBSD::Sysctl.set("kern.ipc.somaxconn", 1024) # root
# ```
#
# Reading works for everyone (a few OIDs need root); writing needs root,
# and inside a jail only OIDs the jail may change can be written.
module FreeBSD::Sysctl
  # True when running on a platform with sysctl(3) as described (FreeBSD).
  SUPPORTED = {{ flag?(:freebsd) }}
end

require "./sysctl/errors"
require "./sysctl/oid"
require "./sysctl/api"
