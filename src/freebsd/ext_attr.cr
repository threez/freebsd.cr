# Entry point for extended attributes: extattr(2), the named `name=value`
# metadata of a file in the `user` and `system` namespaces (extattr(9)),
# like getextattr(8), setextattr(8), lsextattr(8) and rmextattr(8).
#
# Provides:
# - `FreeBSD::ExtAttr.get` / `.get?` / `.get_string` — read a value
# - `FreeBSD::ExtAttr.set` — write one (bytes or a string)
# - `FreeBSD::ExtAttr.delete` / `.delete?` — remove one
# - `FreeBSD::ExtAttr.list` / `.all` / `.has?` — names, or name to value
# - every call takes a path (a symlink in the last component is
#   not followed, the `_link` calls; `follow: true` follows it, the `_file` calls) or an open file (the `_fd` calls)
#
# ```
# require "freebsd/ext_attr"
#
# FreeBSD::ExtAttr.set("/data/report.pdf", :user, "mime_type", "application/pdf")
# FreeBSD::ExtAttr.get_string("/data/report.pdf", :user, "mime_type") # => "application/pdf"
# FreeBSD::ExtAttr.list("/data/report.pdf", :user)                    # => ["mime_type"]
# FreeBSD::ExtAttr.delete("/data/report.pdf", :user, "mime_type")
# ```
#
# The `user` namespace follows the file's permissions (write access to
# set, read access to get; regular files and directories only). The
# `system` namespace is root's. The file system must support them (UFS2 and
# ZFS do), `NotSupportedError` otherwise.
module FreeBSD::ExtAttr
  # True when running on a platform with extattr(2) (FreeBSD).
  SUPPORTED = {{ flag?(:freebsd) }}
end

require "./ext_attr/errors"
require "./ext_attr/lib_ext_attr"
require "./ext_attr/api"
