require "../../privsep"
require "../../nvlist"
require "../../archive"

module FreeBSD::Services
  # The sandboxed archive parser and decompressor. libarchive reading
  # untrusted tar, zip, cpio, ISO 9660, xz, zstd, ... input is the
  # highest-risk parser of this library, so it lives in its own process: the
  # service never opens a path, it only works on the descriptors it is
  # given (the input, and where the output goes), and it runs in Capsicum
  # capability mode.
  module Archive
    # One archive member, as `::FreeBSD::Archive::Entry` says it (raw: the
    # path may be absolute or contain `..`, the mode keeps setuid bits).
    # `size` is nil when the format stores none; negative ids and sizes
    # (crafted headers) are clamped to 0.
    record EntryInfo, path : String, type : ::FreeBSD::Archive::EntryType, size : Int64?, mode : UInt32,
      mtime : Time, uid : Int64, gid : Int64, uname : String?, gname : String?,
      symlink_target : String? do
      include ::FreeBSD::Privsep::Fields

      def self.from_entry(entry : ::FreeBSD::Archive::Entry) : EntryInfo
        new(entry.path, entry.type, entry.size.try { |size| Math.max(size, 0_i64) }, entry.mode, entry.mtime,
          Math.max(entry.uid, 0_i64), Math.max(entry.gid, 0_i64), entry.uname, entry.gname, entry.symlink_target)
      end

      def file? : Bool
        type.file?
      end

      def directory? : Bool
        type.directory?
      end

      def symlink? : Bool
        type.symlink?
      end
    end

    # One page of `list`: the entries from the requested offset, and whether
    # the archive has more after them.
    record Listing, entries : Array(EntryInfo), more : Bool do
      include ::FreeBSD::Privsep::Fields

      def more? : Bool
        more
      end
    end

    # The commands of the archive service.
    #
    # `input` and `output` are descriptors the client opened; the service
    # reads `input` from its current position (the offset is shared with the
    # client's copy: `rewind` between calls) and writes `output` from its
    # current position. Limits (entries, bytes, allowed compressions) are
    # the handler's (`Server`); a client can only ask for less.
    FreeBSD::Privsep.service Api do
      # Entries `offset ... offset + max_entries` of the archive in `input`
      # (at most one frame's worth; `Listing#more?` says whether there are
      # more). Compression is detected and undone, only the allowed ones.
      rpc list(input : IO::FileDescriptor, offset : UInt32, max_entries : UInt32), returns: Listing, timeout: 5.minutes
      # The xz/zstd/gzip/bzip2/... stream in `input`, decompressed into
      # `output`; `filter` names the compression the input must have
      # (`"none"` copies it as it is). At most `max_bytes` are written.
      # Returns the bytes written.
      rpc decompress(input : IO::FileDescriptor, output : IO::FileDescriptor, filter : String, max_bytes : UInt64), returns: UInt64, timeout: 30.minutes
      # The data of the first regular file called `path` in the archive in
      # `input`, written to `output`; at most `max_bytes`. Returns the bytes
      # written.
      rpc read_entry(input : IO::FileDescriptor, path : String, output : IO::FileDescriptor, max_bytes : UInt64), returns: UInt64, timeout: 30.minutes

      # The compression is not in the handler's allow-list.
      error FilterDenied, filter : String, benign: true
      # A limit of the handler (or the client's smaller one) was reached:
      # `what` is `"entries"`, `"total_bytes"`, `"entry_bytes"`, `"output"`,
      # `"path"` or `"max_entries"` (a page size of 0).
      error LimitExceeded, what : String, benign: true
      # No regular file of that path in the archive.
      error NotFound, path : String, benign: true
      # Truncated, corrupt or unknown archive or compression. Counts against
      # the client's error budget (it is the answer to hostile input).
      error BadArchive
      # Writing `output` failed.
      error OutputFailed
    end
  end
end

module FreeBSD::Services::Archive
  # Reads every entry of the archive in `input`, page by page.
  # `input` is rewound before each call.
  def self.each_entry(client : Api::Client, input : IO::FileDescriptor, *, page : UInt32 = 200_u32, & : EntryInfo ->) : Nil
    offset = 0_u32
    loop do
      input.rewind
      listing = client.list(input, offset, page)
      listing.entries.each { |entry| yield entry }
      break if !listing.more? || listing.entries.empty?
      offset += listing.entries.size
    end
  end
end
