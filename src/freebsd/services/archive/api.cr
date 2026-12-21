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
    # Every field is a plain wire value: `kind` is the value of
    # `::FreeBSD::Archive::EntryType`, `size` is 0 and `size_known` false
    # when the format stores none, `mtime` is encoded as seconds since
    # 0001-01-01 (so that it is never negative) and read with `#mtime`.
    record EntryInfo, path : String, kind : UInt32, size : Int64, size_known : Bool, mode : UInt32,
      mtime_offset : UInt64, uid : Int64, gid : Int64, uname : String?, gname : String?,
      symlink_target : String? do
      include ::FreeBSD::NVList::Serializable

      # `entry` as wire data; negative ids and sizes (crafted headers) are
      # clamped to 0 so that they survive the unsigned wire encoding.
      def self.from_entry(entry : ::FreeBSD::Archive::Entry) : EntryInfo
        new(entry.path, entry.type.value.to_u32, Math.max(entry.size || 0_i64, 0_i64), !entry.size.nil?,
          entry.mode, (entry.mtime.to_unix - ::FreeBSD::Archive::Entry::MIN_UNIX).to_u64,
          Math.max(entry.uid, 0_i64), Math.max(entry.gid, 0_i64), entry.uname, entry.gname, entry.symlink_target)
      end

      def type : ::FreeBSD::Archive::EntryType
        ::FreeBSD::Archive::EntryType.from_value?(kind.to_i32) || ::FreeBSD::Archive::EntryType::Unknown
      end

      def size? : Int64?
        size_known ? size : nil
      end

      def mtime : Time
        Time.unix(mtime_offset.to_i64 + ::FreeBSD::Archive::Entry::MIN_UNIX)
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

    # nvlist array codec for `Listing#entries` (an empty list is a null).
    # :nodoc:
    module EntriesCodec
      def self.to_nvlist(value : Array(EntryInfo), builder : ::FreeBSD::NVList::Builder, key : String) : Nil
        if value.empty?
          builder.null(key)
        else
          builder.nvlist_array(key, value) { |child, item| item.to_nvlist_fields(child) }
        end
      end

      def self.from_nvlist(pull : ::FreeBSD::NVList::PullParser, key : String) : Array(EntryInfo)
        pull.read_nvlist_array?(key).try(&.map { |item| EntryInfo.new(item) }) || [] of EntryInfo
      end
    end

    # One page of `list`: the entries from the requested offset, and whether
    # the archive has more after them.
    struct Listing
      include ::FreeBSD::NVList::Serializable

      @[::FreeBSD::NVList::Field(converter: ::FreeBSD::Services::Archive::EntriesCodec)]
      getter entries : Array(EntryInfo)
      getter? more : Bool

      def initialize(@entries : Array(EntryInfo), @more : Bool)
      end
    end
  end
end

# The commands of the archive service.
#
# `input` and `output` are descriptors the client opened; the service
# reads `input` from its current position (the offset is shared with the
# client's copy: `rewind` between calls) and writes `output` from its
# current position. Limits (entries, bytes, allowed compressions) are
# the handler's (`Server`); a client can only ask for less.
FreeBSD::Privsep.service FreeBSD::Services::Archive::Api do
  # Entries `offset ... offset + max_entries` of the archive in `input`
  # (at most one frame's worth; `Listing#more?` says whether there are
  # more). Compression is detected and undone, only the allowed ones.
  rpc list(input : IO::FileDescriptor, offset : UInt32, max_entries : UInt32), returns: FreeBSD::Services::Archive::Listing, timeout: 5.minutes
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
  error FilterDenied, filter : String
  # A limit of the handler (or the client's smaller one) was reached:
  # `what` is `"entries"`, `"total_bytes"`, `"entry_bytes"`, `"output"`,
  # `"path"` or `"max_entries"` (a page size of 0).
  error LimitExceeded, what : String
  # No regular file of that path in the archive.
  error NotFound, path : String
  # Truncated, corrupt or unknown archive or compression.
  error BadArchive
  # Writing `output` failed.
  error OutputFailed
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
