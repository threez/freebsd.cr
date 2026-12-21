{% if flag?(:freebsd) %}
  # libarchive(3) (<archive.h>, <archive_entry.h>). The handles are opaque.
  @[Link("archive")]
  lib LibArchive
    ARCHIVE_EOF    =   1
    ARCHIVE_OK     =   0
    ARCHIVE_RETRY  = -10
    ARCHIVE_WARN   = -20
    ARCHIVE_FAILED = -25
    ARCHIVE_FATAL  = -30

    AE_IFMT   = 0o170000_u32
    AE_IFREG  = 0o100000_u32
    AE_IFLNK  = 0o120000_u32
    AE_IFSOCK = 0o140000_u32
    AE_IFCHR  = 0o020000_u32
    AE_IFBLK  = 0o060000_u32
    AE_IFDIR  = 0o040000_u32
    AE_IFIFO  = 0o010000_u32

    alias Handle = Void*
    alias EntryHandle = Void*

    # la_ssize_t read(struct archive *, void *client, const void **buf)
    alias ReadCallback = Proc(Handle, Void*, Void**, Int64)
    # la_ssize_t write(struct archive *, void *client, const void *buf, size_t n)
    alias WriteCallback = Proc(Handle, Void*, Void*, LibC::SizeT, Int64)
    alias CloseCallback = Proc(Handle, Void*, LibC::Int)

    fun archive_read_new : Handle
    fun archive_read_support_filter_gzip(a : Handle) : LibC::Int
    fun archive_read_support_filter_bzip2(a : Handle) : LibC::Int
    fun archive_read_support_filter_xz(a : Handle) : LibC::Int
    fun archive_read_support_filter_lzma(a : Handle) : LibC::Int
    fun archive_read_support_filter_zstd(a : Handle) : LibC::Int
    fun archive_read_support_filter_lz4(a : Handle) : LibC::Int
    fun archive_read_support_filter_compress(a : Handle) : LibC::Int
    fun archive_read_support_format_all(a : Handle) : LibC::Int
    fun archive_read_support_format_raw(a : Handle) : LibC::Int
    fun archive_read_open(a : Handle, client : Void*, open : Void*, read : ReadCallback, close : CloseCallback) : LibC::Int
    fun archive_read_next_header(a : Handle, entry : EntryHandle*) : LibC::Int
    fun archive_read_data(a : Handle, buf : Void*, size : LibC::SizeT) : Int64
    fun archive_read_close(a : Handle) : LibC::Int
    fun archive_read_free(a : Handle) : LibC::Int
    fun archive_filter_count(a : Handle) : LibC::Int
    fun archive_filter_bytes(a : Handle, n : LibC::Int) : Int64
    fun archive_filter_name(a : Handle, n : LibC::Int) : LibC::Char*
    fun archive_format_name(a : Handle) : LibC::Char*

    fun archive_write_new : Handle
    fun archive_write_add_filter_none(a : Handle) : LibC::Int
    fun archive_write_add_filter_gzip(a : Handle) : LibC::Int
    fun archive_write_add_filter_bzip2(a : Handle) : LibC::Int
    fun archive_write_add_filter_xz(a : Handle) : LibC::Int
    fun archive_write_add_filter_zstd(a : Handle) : LibC::Int
    fun archive_write_set_format_iso9660(a : Handle) : LibC::Int
    fun archive_write_set_format_pax_restricted(a : Handle) : LibC::Int
    fun archive_write_set_format_ustar(a : Handle) : LibC::Int
    fun archive_write_set_format_cpio(a : Handle) : LibC::Int
    fun archive_write_set_format_zip(a : Handle) : LibC::Int
    fun archive_write_set_options(a : Handle, options : LibC::Char*) : LibC::Int
    fun archive_write_set_bytes_in_last_block(a : Handle, n : LibC::Int) : LibC::Int
    fun archive_write_open(a : Handle, client : Void*, open : Void*, write : WriteCallback, close : CloseCallback) : LibC::Int
    fun archive_write_header(a : Handle, entry : EntryHandle) : LibC::Int
    fun archive_write_data(a : Handle, buf : Void*, size : LibC::SizeT) : Int64
    fun archive_write_close(a : Handle) : LibC::Int
    fun archive_write_free(a : Handle) : LibC::Int

    fun archive_errno(a : Handle) : LibC::Int
    fun archive_error_string(a : Handle) : LibC::Char*
    fun archive_set_error(a : Handle, err : LibC::Int, fmt : LibC::Char*, ...) : Void

    fun archive_entry_new : EntryHandle
    fun archive_entry_free(e : EntryHandle) : Void
    fun archive_entry_pathname(e : EntryHandle) : LibC::Char*
    fun archive_entry_symlink(e : EntryHandle) : LibC::Char*
    fun archive_entry_uname(e : EntryHandle) : LibC::Char*
    fun archive_entry_gname(e : EntryHandle) : LibC::Char*
    fun archive_entry_size(e : EntryHandle) : Int64
    fun archive_entry_size_is_set(e : EntryHandle) : LibC::Int
    fun archive_entry_filetype(e : EntryHandle) : UInt32
    fun archive_entry_mode(e : EntryHandle) : UInt32
    fun archive_entry_mtime(e : EntryHandle) : LibC::TimeT
    fun archive_entry_mtime_nsec(e : EntryHandle) : LibC::Long
    fun archive_entry_uid(e : EntryHandle) : Int64
    fun archive_entry_gid(e : EntryHandle) : Int64
    fun archive_entry_set_pathname(e : EntryHandle, name : LibC::Char*) : Void
    fun archive_entry_set_symlink(e : EntryHandle, name : LibC::Char*) : Void
    fun archive_entry_set_uname(e : EntryHandle, name : LibC::Char*) : Void
    fun archive_entry_set_gname(e : EntryHandle, name : LibC::Char*) : Void
    fun archive_entry_set_size(e : EntryHandle, size : Int64) : Void
    fun archive_entry_set_filetype(e : EntryHandle, type : UInt32) : Void
    fun archive_entry_set_perm(e : EntryHandle, perm : UInt32) : Void
    fun archive_entry_set_uid(e : EntryHandle, uid : Int64) : Void
    fun archive_entry_set_gid(e : EntryHandle, gid : Int64) : Void
    fun archive_entry_set_mtime(e : EntryHandle, sec : LibC::TimeT, nsec : LibC::Long) : Void
    fun archive_entry_set_atime(e : EntryHandle, sec : LibC::TimeT, nsec : LibC::Long) : Void
    fun archive_entry_set_ctime(e : EntryHandle, sec : LibC::TimeT, nsec : LibC::Long) : Void
    fun archive_entry_set_birthtime(e : EntryHandle, sec : LibC::TimeT, nsec : LibC::Long) : Void
  end
{% end %}
