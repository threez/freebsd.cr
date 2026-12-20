# Entry point for libarchive(3), the archive library in the FreeBSD base
# system: reading tar, cpio, zip, ISO 9660, ... archives (also xz, zstd,
# gzip, bzip2 compressed) from any `IO`, and writing archives, in
# particular ISO 9660 images with Rock Ridge, to any `IO`.
#
# Provides:
# - `FreeBSD::Archive::Reader` — entries and their data, streaming, from an IO
# - `FreeBSD::Archive::Writer` — tar, cpio, zip and iso9660 (volume id,
#   Rock Ridge, Joliet) from in-memory entries or IOs
# - `FreeBSD::Archive::Entry` — path, type, size, mode, owner, mtime
#
# ```
# require "freebsd/archive"
#
# File.open("base.txz") do |file|
#   FreeBSD::Archive::Reader.open(file) do |archive|
#     archive.each_entry do |entry|
#       puts "#{entry.path} #{entry.size}"
#     end
#   end
# end
#
# io = IO::Memory.new
# FreeBSD::Archive::Writer.iso9660(io, volume_id: "cidata") do |iso|
#   iso.add_file("meta-data", "instance-id: x\n")
# end
# ```
#
# Links libarchive (`-larchive`), which is part of the base system.
module FreeBSD::Archive
  # True when running on a platform with libarchive in the base system
  # (FreeBSD).
  SUPPORTED = {{ flag?(:freebsd) }}
end

require "./archive/errors"
require "./archive/lib_archive"
require "./archive/entry"
require "./archive/reader"
require "./archive/writer"
