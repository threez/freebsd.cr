{% if flag?(:freebsd) %}
  # chflags(2) and friends (<sys/stat.h>); stat(2) comes from Crystal's LibC.
  lib LibFileFlags
    fun chflags(path : LibC::Char*, flags : LibC::ULong) : LibC::Int
    fun lchflags(path : LibC::Char*, flags : LibC::ULong) : LibC::Int
    fun fchflags(fd : LibC::Int, flags : LibC::ULong) : LibC::Int
  end
{% end %}

module FreeBSD::FileFlags
  # The flags to set and clear that a chflags(1) flag list stands for.
  record Change, set : Flag, clear : Flag do
    # The flags after applying this to *current*.
    def apply(current : Flag) : Flag
      (current & ~clear) | set
    end
  end

  # Parses a chflags(1) flag list like strtofflags(3): comma (or blank)
  # separated keywords (`nodump`, `uchg`, `schg`, …, aliases such as
  # `schange`), a `no` prefix (or `dump` for `nodump`) clearing the flag.
  # Raises `InvalidError` for an unknown keyword.
  def self.parse(text : String) : Change
    set = Flag::None
    clear = Flag::None
    text.split(/[,\s]+/, remove_empty: true) do |word|
      if flag = ALIASES[word]?
        set |= flag
      elsif word == "dump"
        clear |= Flag::NoDump
      elsif word.starts_with?("no") && (flag = ALIASES[word[2..]]?)
        clear |= flag
      else
        raise InvalidError.new("strtofflags", "unknown file flag #{word.inspect}")
      end
    end
    Change.new(set, clear)
  end

  # :nodoc:
  # Raises `ArgumentError` for a NUL byte in *path*: the kernel would read
  # only up to it.
  def self.check_no_nul!(path : String | Path) : Nil
    raise ArgumentError.new("path contains a NUL byte") if path.to_s.byte_index(0_u8)
  end

  # The flags of *path* (stat(2) `st_flags`). A symlink in the last
  # component is not followed by default (`follow: false`: the link's own
  # flags, like lstat(2)); `follow: true` reads the flags of its target.
  def self.get(path : String | Path, *, follow : Bool = false) : Flag
    {% if flag?(:freebsd) %}
      check_no_nul!(path)
      stat = uninitialized LibC::Stat
      result = follow ? LibC.stat(path.to_s, pointerof(stat)) : LibC.lstat(path.to_s, pointerof(stat))
      raise Error.from_errno("stat", path.to_s) if result != 0
      Flag.new(stat.st_flags.to_u32)
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # The flags of an open file (fstat(2)).
  def self.get(io : IO::FileDescriptor) : Flag
    {% if flag?(:freebsd) %}
      stat = uninitialized LibC::Stat
      raise Error.from_errno("fstat", "fd #{io.fd}") if LibC.fstat(io.fd, pointerof(stat)) != 0
      Flag.new(stat.st_flags.to_u32)
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # Sets the flags of *path* to exactly *flags* (lchflags(2) by
  # default, which acts on a symlink itself; `follow: true` uses chflags(2)
  # and follows it). Raises
  # `SecurelevelError` when a raised securelevel forbids it,
  # `PermissionError` for a missing right, `NotSupportedError` when the
  # file system keeps no flags.
  def self.set(path : String | Path, flags : Flag, *, follow : Bool = false) : Nil
    {% if flag?(:freebsd) %}
      check_no_nul!(path)
      op = follow ? "chflags" : "lchflags"
      result = follow ? LibFileFlags.chflags(path.to_s, flags.value.to_u64) : LibFileFlags.lchflags(path.to_s, flags.value.to_u64)
      raise failure(op, path.to_s, flags, -> { get(path, follow: follow) }) if result != 0
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # Sets the flags of an open file to exactly *flags* (fchflags(2)).
  def self.set(io : IO::FileDescriptor, flags : Flag) : Nil
    {% if flag?(:freebsd) %}
      raise failure("fchflags", "fd #{io.fd}", flags, -> { get(io) }) if LibFileFlags.fchflags(io.fd, flags.value.to_u64) != 0
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # Turns *flags* on, keeping the others; returns the new flags.
  def self.add(target : String | Path | IO::FileDescriptor, flags : Flag) : Flag
    change(target, Change.new(flags, Flag::None))
  end

  # Turns *flags* off, keeping the others; returns the new flags.
  def self.remove(target : String | Path | IO::FileDescriptor, flags : Flag) : Flag
    change(target, Change.new(Flag::None, flags))
  end

  # Applies a chflags(1) flag list to the current flags: `"uchg,nodump"`,
  # `"nouchg"`, `"dump"`. An octal number replaces them (`"0"` clears
  # all). Returns the new flags.
  def self.modify(target : String | Path | IO::FileDescriptor, text : String) : Flag
    if text.matches?(/\A[0-7]+\z/)
      flags = Flag.new(text.to_u32(8))
      set(target, flags)
      return flags
    end
    change(target, parse(text))
  end

  # Applies *change* (read, modify, write). A symlink in the last component
  # is not followed by default (`follow: false`): the flags of the link
  # itself are changed (lchflags(2)). Pass `follow: true` to change the file
  # it points to.
  #
  # The path is opened once (without blocking on a FIFO; with `O_NOFOLLOW`
  # unless `follow: true`) and the flags are read and written through that
  # descriptor, so they are changed on the file they were read from even if
  # the path is swapped meanwhile. Only a symlink itself (which cannot be
  # opened) uses the path twice: do not change links in a directory others
  # can write to.
  def self.change(target : String | Path | IO::FileDescriptor, change : Change, *, follow : Bool = false) : Flag
    {% if flag?(:freebsd) %}
      unless target.is_a?(IO::FileDescriptor)
        check_no_nul!(target)
        open_flags = LibC::O_RDONLY | LibC::O_NONBLOCK | LibC::O_CLOEXEC
        open_flags |= LibC::O_NOFOLLOW unless follow
        fd = LibC.open(target.to_s, open_flags)
        if fd >= 0
          io = IO::FileDescriptor.new(fd)
          begin
            return change(io, change)
          ensure
            io.close
          end
        end
        errno = Errno.value
        # a symlink with follow: false is changed through its path
        # (lchflags); a file the caller owns but cannot read falls back to
        # the path as well
        unless errno.eacces? || (!follow && (errno == Errno::ELOOP || errno == Errno::EMLINK))
          raise Error.from_errno("open", target.to_s, errno)
        end
      end
    {% end %}
    current = target.is_a?(IO::FileDescriptor) ? get(target) : get(target, follow: follow)
    flags = change.apply(current)
    return flags if flags == current
    if target.is_a?(IO::FileDescriptor)
      set(target, flags)
    else
      set(target, flags, follow: follow)
    end
    flags
  end

  # The kernel's securelevel (`kern.securelevel`), -1 for the unset
  # default, nil when it cannot be read.
  def self.securelevel : Int32?
    Sysctl.get_i64?("kern.securelevel").try(&.to_i32)
  rescue Sysctl::Error
    nil
  end

  # Builds the error for a failed call with errno in `Errno.value`. A
  # raised securelevel makes the kernel refuse (EPERM) the change of
  # system flags and any change of a file that has them; that case is
  # told apart as `SecurelevelError`.
  private def self.failure(op : String, subject : String, wanted : Flag, current : -> Flag) : Error
    errno = Errno.value
    if errno.eperm? && LibC.getuid == 0 && (level = securelevel) && level > 0
      have = begin
        current.call
      rescue Error
        Flag::None
      end
      touched = (have ^ wanted).system_flags? || have.system_flags?
      if touched
        return SecurelevelError.new(op, "#{op} #{subject}: #{errno.message} (securelevel is #{level}; " \
                                        "system flags can only change at securelevel 0 or below)", level, errno)
      end
    end
    Error.from_errno(op, subject, errno)
  end
end
