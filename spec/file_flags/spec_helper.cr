require "../spec_helper"
require "file_utils"
require "../../src/freebsd/file_flags"

FLAGS_ROOT = {{ flag?(:freebsd) }} && LibC.getuid == 0

lib LibC
  fun fflagstostr(flags : UInt64) : UInt8*
  fun strtofflags(stringp : UInt8**, set : UInt64*, clr : UInt64*) : Int32
  fun free(ptr : Void*) : Void
end

# A fresh directory with a file in it, removed afterwards with its flags
# cleared first (immutable files cannot be deleted).
def with_flag_file(&)
  dir = File.join(Dir.tempdir, "crspec_flags_#{Process.pid}_#{Random.rand(1_000_000)}")
  Dir.mkdir_p(dir)
  path = File.join(dir, "file")
  File.write(path, "data")
  begin
    # ZFS marks a new file `uarch`; start from no flags.
    FreeBSD::FileFlags.set(path, FreeBSD::FileFlags::Flag::None) rescue nil
    yield path
  ensure
    {% if flag?(:freebsd) %}
      Dir.each_child(dir) do |name|
        FreeBSD::FileFlags.set(File.join(dir, name), FreeBSD::FileFlags::Flag::None, follow: false) rescue nil
      end
    {% end %}
    FileUtils.rm_rf(dir)
  end
end

# What libc's fflagstostr(3) writes for *flags*.
def libc_flags_string(flags : UInt32) : String
  ptr = LibC.fflagstostr(flags.to_u64)
  text = String.new(ptr)
  LibC.free(ptr.as(Void*))
  text
end

# The flags of a file without `uarch`, which ZFS sets by itself whenever a
# file changes (the DOS archive bit).
def got(target, **options) : FreeBSD::FileFlags::Flag
  FreeBSD::FileFlags.get(target, **options) & ~FreeBSD::FileFlags::Flag::UserArchive
end
