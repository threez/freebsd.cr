# Entry point for fstab(5): reading, editing and writing `/etc/fstab` (or
# any file in that format), the way getfsent(3) understands it.
#
# Provides:
# - `FreeBSD::Fstab.read` / `.parse` / `.entries` — a `Table` of typed
#   `Entry` records (spec, file, vfstype, options, dump freq, fsck pass)
# - `FreeBSD::Fstab::Table` — find, add, replace and delete entries while
#   comments, blank lines and untouched entries stay byte for byte
# - `FreeBSD::Fstab::Table#write` — atomic write, only when the text changed
#   (`FreeBSD::AtomicFile`)
#
# ```
# require "freebsd/fstab"
#
# table = FreeBSD::Fstab.read # /etc/fstab
# table.find_file("/").try &.spec
# table.set(FreeBSD::Fstab::Entry.new("tmpfs", "/tmp", "tmpfs", "rw,size=1g,mode=1777"))
# table.delete("/old")
# table.write
# ```
#
# Pure Crystal: no libc calls, so it works everywhere, in a sandbox and on
# files other than `/etc/fstab`. Writing a file needs write access to it.
module FreeBSD::Fstab
  # Always true: parsing needs no FreeBSD API.
  SUPPORTED = true

  # The system's file system table.
  DEFAULT_PATH = "/etc/fstab"
end

require "./atomic_file"
require "./fstab/errors"
require "./fstab/vis"
require "./fstab/entry"
require "./fstab/table"
require "./fstab/api"
