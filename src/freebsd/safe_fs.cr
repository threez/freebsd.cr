# Descriptor-based file system operations that do not follow symlinks and do
# not race: the base of every place in this library that reads or writes files
# a less trusted party can influence (a mounted guest disk, a jail root, a
# directory other users can write to). See THREAT.md.
#
# Three rules hold everywhere in this module:
#
# - Paths are walked one component at a time with `openat(2)` on directory
#   descriptors, never by handing a long path to the kernel. With `root:`, the
#   walk starts at the root's descriptor and can never leave it: `..` and empty
#   components are refused, and by default no symlink is followed
#   (`Resolve::NoFollow`); `Resolve::Beneath` lets symlinks that stay inside
#   the root work (`O_RESOLVE_BENEATH`).
# - The last component is never followed: a symlink there is an error
#   (`SymlinkError`), not something to write through or replace silently.
# - Files are created with `O_EXCL | O_NOFOLLOW` and fixed up through the
#   descriptor (`fchmod`, `fchown`), so nothing is looked up by name twice.
#
# ```
# require "freebsd/safe_fs"
#
# # Write into an untrusted guest's root, whatever symlinks it planted:
# FreeBSD::SafeFS.write_file("/mnt/guest", "etc/ssh/sshd_config", text, mode: 0o644)
# FreeBSD::SafeFS.remove_tree("/mnt/guest", "home/alice")
# ```
module FreeBSD::SafeFS
  class Error < Exception
    getter errno : Errno?

    def initialize(message : String, @errno : Errno? = nil)
      super(message)
    end
  end

  # The last component is a symlink (or an intermediate one, in `NoFollow` mode).
  class SymlinkError < Error; end

  # The path is not usable: NUL byte, `..`, empty component, outside the root.
  class PathError < Error; end

  # The target exists and is not a regular file (or not a directory).
  class NotRegularError < Error; end

  # The file is larger than the limit given to `read_file`.
  class TooLargeError < Error; end

  # How intermediate path components are resolved below a root.
  enum Resolve
    # No symlink at all: every component must be a real directory.
    NoFollow
    # Symlinks may be used as long as they stay below the root
    # (`O_RESOLVE_BENEATH`; absolute and escaping links fail).
    Beneath
  end

  lib LibSafeFS
    fun openat(fd : Int32, path : UInt8*, flags : Int32, ...) : Int32
    fun fstatat(fd : Int32, path : UInt8*, buf : LibC::Stat*, flag : Int32) : Int32
    fun unlinkat(fd : Int32, path : UInt8*, flag : Int32) : Int32
    fun renameat(from_fd : Int32, from : UInt8*, to_fd : Int32, to : UInt8*) : Int32
    fun fchmodat(fd : Int32, path : UInt8*, mode : UInt16, flag : Int32) : Int32
    fun mkdirat(fd : Int32, path : UInt8*, mode : UInt16) : Int32
    fun fdopendir(fd : Int32) : LibC::DIR*
  end

  O_RDONLY            =     0x0000
  O_WRONLY            =     0x0001
  O_NONBLOCK          =     0x0004
  O_NOFOLLOW          =     0x0100
  O_CREAT             =     0x0200
  O_EXCL              =     0x0800
  O_NOCTTY            =     0x8000
  O_DIRECTORY         = 0x00020000
  O_CLOEXEC           = 0x00100000
  O_RESOLVE_BENEATH   = 0x00800000
  AT_SYMLINK_NOFOLLOW =     0x0200
  AT_REMOVEDIR        =     0x0800

  # Largest file `read_file` returns unless told otherwise.
  DEFAULT_MAX_READ = 16 * 1024 * 1024

  # Raises `PathError` for an empty string or one with a NUL byte (the kernel
  # would silently read only up to the NUL, so the checked value and the used
  # value would differ).
  def self.check_string!(value : String, what : String = "path") : String
    raise PathError.new("#{what} is empty") if value.empty?
    raise PathError.new("#{what} contains a NUL byte") if value.byte_index(0_u8)
    value
  end

  # Splits *path* into components for a walk below a root: leading slashes
  # and `.` are dropped; `..` and empty components inside the path are refused.
  def self.components(path : String) : Array(String)
    check_string!(path)
    parts = [] of String
    path.split('/') do |part|
      next if part.empty? || part == "."
      raise PathError.new("#{path.inspect}: '..' is not allowed") if part == ".."
      parts << part
    end
    parts
  end

  # Opens a directory descriptor (`O_DIRECTORY | O_CLOEXEC`). The path is
  # resolved by the kernel as usual: use it for paths the caller owns; for
  # anything below an untrusted root, `with_parent` walks it safely.
  def self.open_dir(path : String, *, nofollow : Bool = false) : Int32
    check_string!(path)
    flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC
    flags |= O_NOFOLLOW if nofollow
    fd = LibSafeFS.openat(AT_FDCWD, path, flags)
    raise error("open #{path}") if fd < 0
    fd
  end

  AT_FDCWD = -100
  # errno of a path that leaves the root under O_RESOLVE_BENEATH
  ENOTCAPABLE = 93
  EMLINK      = 31

  # Walks *relative* (components only) from the directory *fd* and returns a
  # new descriptor for the deepest directory. With *create* missing
  # directories are made with *mode*. The caller closes the result; *fd* is
  # not closed.
  def self.walk(fd : Int32, parts : Array(String), *, resolve : Resolve = Resolve::NoFollow,
                create : Bool = false, mode : Int32 = 0o755, owner : {Int, Int}? = nil) : Int32
    current = LibSafeFS.openat(fd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC)
    raise error("dup") if current < 0
    begin
      parts.each do |part|
        current = step(current, part, resolve, create, mode, owner)
      end
      current
    rescue ex
      LibC.close(current)
      raise ex
    end
  end

  private def self.step(dir : Int32, part : String, resolve : Resolve, create : Bool, mode : Int32, owner : {Int, Int}?) : Int32
    flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC
    flags |= resolve.no_follow? ? O_NOFOLLOW : O_RESOLVE_BENEATH
    2.times do |attempt|
      opened = LibSafeFS.openat(dir, part, flags)
      if opened >= 0
        LibC.close(dir)
        return opened
      end
      errno = Errno.value
      if errno.enoent? && create && attempt == 0
        make_dir(dir, part, flags, mode, owner)
        next
      end
      LibC.close(dir)
      if symlink_errno?(errno) || errno.enotdir?
        raise SymlinkError.new("#{part.inspect} is not a plain directory (symlink or not a directory)", errno)
      end
      raise error("open directory #{part}", errno)
    end
    LibC.close(dir)
    raise Error.new("cannot create directory #{part}")
  end

  # mkdirat(2), then the mode and owner through a descriptor (mkdir applies
  # the umask). Closes *dir* and raises when the directory cannot be made.
  private def self.make_dir(dir : Int32, part : String, flags : Int32, mode : Int32, owner : {Int, Int}?) : Nil
    made = LibSafeFS.mkdirat(dir, part, mode.to_u16) == 0
    if !made && !Errno.value.eexist?
      failure = error("mkdir #{part}")
      LibC.close(dir)
      raise failure
    end
    return unless owner
    fresh = LibSafeFS.openat(dir, part, flags)
    failure = if fresh < 0
                error("open directory #{part}")
              elsif LibC.fchown(fresh, owner[0].to_u32, owner[1].to_u32) != 0
                error("fchown #{part}")
              elsif LibC.fchmod(fresh, LibC::ModeT.new(mode)) != 0
                error("fchmod #{part}")
              end
    LibC.close(fresh) if fresh >= 0
    return unless failure
    LibSafeFS.unlinkat(dir, part, AT_REMOVEDIR) if made
    LibC.close(dir)
    raise failure
  end

  # Yields a descriptor for the directory that contains *path* and the name
  # of the last component, then closes the descriptor.
  #
  # With *root* the path is taken below it (a leading `/` is dropped) and
  # walked without following symlinks (or `Resolve::Beneath`); without it,
  # *path* is opened as given (the caller trusts its own directories) and
  # only the last component is protected.
  def self.with_parent(root : String?, path : String, *, resolve : Resolve = Resolve::NoFollow,
                       create : Bool = false, mode : Int32 = 0o755, owner : {Int, Int}? = nil, & : Int32, String -> T) : T forall T
    check_string!(path)
    if root
      root_fd = open_dir(root)
      begin
        dir, name = walk_parent(root_fd, path, resolve, create, mode, owner)
      ensure
        LibC.close(root_fd)
      end
    else
      name = File.basename(path)
      raise PathError.new("#{path.inspect} has no file name") if name.empty? || name.in?(".", "..", "/")
      dirname = File.dirname(path)
      if create && !Dir.exists?(dirname)
        Dir.mkdir_p(dirname, mode)
      end
      dir = open_dir(dirname)
    end
    begin
      yield dir, name
    ensure
      LibC.close(dir)
    end
  end

  # `with_parent` for a root that is an open directory descriptor *root_fd*
  # (the descriptor is not closed): the path is walked below it one component
  # at a time, so the kernel confines it to that directory (in capability mode
  # too, with the descriptor's rights limited to what the caller needs).
  # This is the form to use in a process that cannot open paths.
  def self.with_parent_at(root_fd : Int32, path : String, *, resolve : Resolve = Resolve::NoFollow,
                          create : Bool = false, mode : Int32 = 0o755, owner : {Int, Int}? = nil, & : Int32, String -> T) : T forall T
    dir, name = walk_parent(root_fd, path, resolve, create, mode, owner)
    begin
      yield dir, name
    ensure
      LibC.close(dir)
    end
  end

  # The directory that contains *path* below *root_fd* (new descriptor, the
  # caller closes it) and the last component.
  private def self.walk_parent(root_fd : Int32, path : String, resolve : Resolve, create : Bool,
                               mode : Int32, owner : {Int, Int}?) : {Int32, String}
    check_string!(path)
    parts = components(path)
    raise PathError.new("#{path.inspect} names the root itself") if parts.empty?
    name = parts.pop
    {walk(root_fd, parts, resolve: resolve, create: create, mode: mode, owner: owner), name}
  end

  # What open(2) answers for a symlink under `O_NOFOLLOW` (FreeBSD: EMLINK,
  # other systems ELOOP) or a path that leaves the root (`O_RESOLVE_BENEATH`:
  # ENOTCAPABLE).
  def self.symlink_errno?(errno : Errno) : Bool
    errno.eloop? || errno.value == EMLINK || errno.value == ENOTCAPABLE
  end

  # A second descriptor for the directory *fd* (re-opened as `.`, so the
  # two do not share an offset; `dup(2)` is not declared here because it
  # clashes with other platforms' LibC).
  def self.reopen_dir(fd : Int32) : Int32
    LibSafeFS.openat(fd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC)
  end

  # `fstatat(2)` without following the last component. nil when it does not exist.
  def self.lstat(dir : Int32, name : String) : LibC::Stat?
    stat = uninitialized LibC::Stat
    if LibSafeFS.fstatat(dir, name, pointerof(stat), AT_SYMLINK_NOFOLLOW) != 0
      errno = Errno.value
      return if errno.enoent?
      raise error("stat #{name}", errno)
    end
    stat
  end

  def self.regular?(stat : LibC::Stat) : Bool
    (stat.st_mode & LibC::S_IFMT) == LibC::S_IFREG
  end

  def self.directory?(stat : LibC::Stat) : Bool
    (stat.st_mode & LibC::S_IFMT) == LibC::S_IFDIR
  end

  def self.symlink?(stat : LibC::Stat) : Bool
    (stat.st_mode & LibC::S_IFMT) == LibC::S_IFLNK
  end

  # Opens *path* below *root* (or at *path*) once, without following a symlink
  # in the last component, and returns the descriptor. This is the way to use
  # path-based calls on a tree you do not trust: open here, then hand the
  # descriptor to the descriptor forms of `ACL`, `ExtAttr`, `FileFlags`,
  # `Mount`, `File.info` and so on, so the object checked is the object used
  # (the path is not resolved again per call). *flags* are open(2) flags
  # (`O_RDONLY` by default; add `O_DIRECTORY` for a directory). The caller
  # closes the result.
  #
  # ```
  # file = FreeBSD::SafeFS.open_beneath("/mnt/guest", "etc/passwd")
  # begin
  #   FreeBSD::ACL.get(file)
  # ensure
  #   file.close
  # end
  # ```
  def self.open_beneath(root : String?, path : String, flags : Int32 = O_RDONLY, *, resolve : Resolve = Resolve::NoFollow) : IO::FileDescriptor
    with_parent(root, path, resolve: resolve) do |dir, name|
      open_in(dir, name, path, flags)
    end
  end

  # `open_beneath` below the directory descriptor *root_fd* (see `with_parent_at`).
  def self.open_beneath_at(root_fd : Int32, path : String, flags : Int32 = O_RDONLY, *, resolve : Resolve = Resolve::NoFollow) : IO::FileDescriptor
    with_parent_at(root_fd, path, resolve: resolve) do |dir, name|
      open_in(dir, name, path, flags)
    end
  end

  private def self.open_in(dir : Int32, name : String, path : String, flags : Int32) : IO::FileDescriptor
    fd = LibSafeFS.openat(dir, name, flags | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY | O_CLOEXEC)
    if fd < 0
      errno = Errno.value
      raise SymlinkError.new("#{path.inspect} is a symlink", errno) if symlink_errno?(errno)
      raise error("open #{path}", errno)
    end
    IO::FileDescriptor.new(fd, blocking: true)
  end

  # Reads a regular file below *root* (or at *path*) without following a
  # symlink in the last component and without blocking on a FIFO or device.
  # nil when it does not exist. `TooLargeError` above *max* bytes.
  def self.read_file(root : String?, path : String, *, max : Int = DEFAULT_MAX_READ, resolve : Resolve = Resolve::NoFollow) : String?
    with_parent(root, path, resolve: resolve) do |dir, name|
      read_in(dir, name, path, max)
    end
  end

  # `read_file` below the directory descriptor *root_fd* (see `with_parent_at`).
  def self.read_file_at(root_fd : Int32, path : String, *, max : Int = DEFAULT_MAX_READ, resolve : Resolve = Resolve::NoFollow) : String?
    with_parent_at(root_fd, path, resolve: resolve) do |dir, name|
      read_in(dir, name, path, max)
    end
  end

  private def self.read_in(dir : Int32, name : String, path : String, max : Int) : String?
    fd = LibSafeFS.openat(dir, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY | O_CLOEXEC)
    if fd < 0
      errno = Errno.value
      return if errno.enoent?
      raise SymlinkError.new("#{path.inspect} is a symlink", errno) if symlink_errno?(errno)
      raise error("open #{path}", errno)
    end
    begin
      stat = uninitialized LibC::Stat
      raise error("fstat #{path}") if LibC.fstat(fd, pointerof(stat)) != 0
      raise NotRegularError.new("#{path.inspect} is not a regular file") unless regular?(stat)
      raise TooLargeError.new("#{path.inspect} is #{stat.st_size} bytes (limit #{max})") if stat.st_size > max
      out = IO::Memory.new
      buffer = Bytes.new(16384)
      loop do
        n = LibC.read(fd, buffer.to_unsafe, buffer.size)
        if n < 0
          next if Errno.value.eintr?
          raise error("read #{path}")
        end
        break if n == 0
        out.write(buffer[0, n])
        raise TooLargeError.new("#{path.inspect} grew beyond #{max} bytes") if out.bytesize > max
      end
      out.to_s
    ensure
      LibC.close(fd)
    end
  end

  # Writes *content* to a new file next to *name* (exclusive, not following
  # anything), applies *mode* and *owner* through the descriptor, syncs and
  # renames it over *name* inside the directory *dir*. The temporary file is
  # removed on any failure. `SymlinkError` / `NotRegularError` when *name*
  # exists as a symlink or something that is not a regular file.
  def self.replace_file(dir : Int32, name : String, content : Bytes, *, mode : Int32, owner : {Int, Int}? = nil, sync : Bool = true) : Nil
    if existing = lstat(dir, name)
      raise SymlinkError.new("#{name.inspect} is a symlink") if symlink?(existing)
      raise NotRegularError.new("#{name.inspect} is not a regular file") unless regular?(existing)
    end
    tmp = ".#{name}.#{Process.pid}.#{Random::Secure.hex(6)}.tmp"
    fd = LibSafeFS.openat(dir, tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
    raise error("create #{tmp}") if fd < 0
    begin
      prepare(fd, tmp, mode, owner)
      write_all(fd, tmp, content)
      raise error("fsync #{tmp}") if sync && LibC.fsync(fd) != 0
      LibC.close(fd)
      fd = -1
      raise error("rename #{tmp}") if LibSafeFS.renameat(dir, tmp, dir, name) != 0
      LibC.fsync(dir) if sync
      tmp = nil
    ensure
      LibC.close(fd) if fd >= 0
      LibSafeFS.unlinkat(dir, tmp, 0) if tmp
    end
  end

  # Mode and owner of a new temporary file, through its descriptor. A
  # failing fchown is an error; an owner that is right already is not touched.
  private def self.prepare(fd : Int32, tmp : String, mode : Int32, owner : {Int, Int}?) : Nil
    raise error("fchmod #{tmp}") if LibC.fchmod(fd, LibC::ModeT.new(mode)) != 0
    return unless owner
    stat = uninitialized LibC::Stat
    LibC.fstat(fd, pointerof(stat))
    return if stat.st_uid == owner[0] && stat.st_gid == owner[1]
    raise error("fchown #{tmp}") if LibC.fchown(fd, owner[0].to_u32, owner[1].to_u32) != 0
  end

  private def self.write_all(fd : Int32, tmp : String, content : Bytes) : Nil
    written = 0
    while written < content.size
      n = LibC.write(fd, content.to_unsafe + written, content.size - written)
      if n < 0
        next if Errno.value.eintr?
        raise error("write #{tmp}")
      end
      written += n
    end
  end

  # Writes a file below *root* (or at *path*): see `replace_file`. *create*
  # makes missing parent directories.
  def self.write_file(root : String?, path : String, content : String | Bytes, *, mode : Int32 = 0o644,
                      owner : {Int, Int}? = nil, create : Bool = false, resolve : Resolve = Resolve::NoFollow, sync : Bool = true) : Nil
    bytes = content.is_a?(String) ? content.to_slice : content
    with_parent(root, path, resolve: resolve, create: create, owner: owner) do |dir, name|
      replace_file(dir, name, bytes, mode: mode, owner: owner, sync: sync)
    end
  end

  # `write_file` below the directory descriptor *root_fd* (see `with_parent_at`).
  def self.write_file_at(root_fd : Int32, path : String, content : String | Bytes, *, mode : Int32 = 0o644,
                         owner : {Int, Int}? = nil, create : Bool = false, resolve : Resolve = Resolve::NoFollow, sync : Bool = true) : Nil
    bytes = content.is_a?(String) ? content.to_slice : content
    with_parent_at(root_fd, path, resolve: resolve, create: create, owner: owner) do |dir, name|
      replace_file(dir, name, bytes, mode: mode, owner: owner, sync: sync)
    end
  end

  # Makes *path* (and missing parents) below *root* as real directories.
  def self.mkdir_p(root : String, path : String, *, mode : Int32 = 0o755, owner : {Int, Int}? = nil, resolve : Resolve = Resolve::NoFollow) : Nil
    parts = components(path)
    root_fd = open_dir(root)
    begin
      LibC.close(walk(root_fd, parts, resolve: resolve, create: true, mode: mode, owner: owner))
    ensure
      LibC.close(root_fd)
    end
  end

  # `mkdir_p` below the directory descriptor *root_fd*.
  def self.mkdir_p_at(root_fd : Int32, path : String, *, mode : Int32 = 0o755, owner : {Int, Int}? = nil, resolve : Resolve = Resolve::NoFollow) : Nil
    LibC.close(walk(root_fd, components(path), resolve: resolve, create: true, mode: mode, owner: owner))
  end

  # The entry names of the directory *path* below *root_fd* (the root itself
  # for an empty path or `"."`), without `.` and `..`. The directory is
  # reached through the safe walk; a symlink on the way raises `SymlinkError`.
  # With *max_entries* a directory that holds more raises `TooLargeError`.
  def self.list_at(root_fd : Int32, path : String = ".", *, resolve : Resolve = Resolve::NoFollow, max_entries : Int32? = nil) : Array(String)
    dir = walk(root_fd, components(path), resolve: resolve)
    handle = LibSafeFS.fdopendir(dir)
    if handle.null?
      failure = error("fdopendir #{path}")
      LibC.close(dir)
      raise failure
    end
    names = [] of String
    begin
      while entry = LibC.readdir(handle)
        name = String.new(entry.value.d_name.to_unsafe)
        next if name == "." || name == ".."
        raise TooLargeError.new("#{path.inspect} has more entries than allowed") if max_entries && names.size >= max_entries
        names << name
      end
    ensure
      LibC.closedir(handle) # closes dir
    end
    names
  end

  # Removes *path* below *root*: a file or symlink is unlinked (never
  # followed), a directory is emptied and removed through descriptors, without
  # following symlinks or crossing onto another file system. `PathError` for
  # the root itself. true when something was removed.
  #
  # The depth of the tree does not matter: it uses neither recursion nor a
  # descriptor per level. With *max_entries* a tree that holds more raises
  # `TooLargeError`; what was removed until then stays removed, and calling
  # again goes on.
  def self.remove_tree(root : String, path : String, *, resolve : Resolve = Resolve::NoFollow, max_entries : Int32? = nil) : Bool
    with_parent(root, path, resolve: resolve) do |dir, name|
      stat = lstat(dir, name)
      next false unless stat
      remove_entry(dir, name, stat, max_entries)
      true
    end
  end

  # Unlinks the file or symlink *path* below *root* (never a directory, never
  # following the last component). true when something was removed.
  def self.unlink(root : String, path : String, *, resolve : Resolve = Resolve::NoFollow) : Bool
    with_parent(root, path, resolve: resolve) do |dir, name|
      next true if LibSafeFS.unlinkat(dir, name, 0) == 0
      errno = Errno.value
      next false if errno.enoent?
      raise error("unlink #{name}", errno)
    end
  end

  # `remove_tree` below the directory descriptor *root_fd*.
  def self.remove_tree_at(root_fd : Int32, path : String, *, resolve : Resolve = Resolve::NoFollow, max_entries : Int32? = nil) : Bool
    with_parent_at(root_fd, path, resolve: resolve) do |dir, name|
      stat = lstat(dir, name)
      next false unless stat
      remove_entry(dir, name, stat, max_entries)
      true
    end
  end

  # A directory `remove_entry` is in: its name in the parent, its identity and
  # the subdirectories still to remove.
  private record Level, name : String, dev : LibC::DevT, ino : LibC::InoT, pending : Array(String)

  # Works without recursion and with one or two descriptors, so that neither
  # the stack nor the descriptor limit bounds the depth. The way back up is
  # `..`, checked against the identity of the directory it came from: a
  # directory moved meanwhile ends the removal instead of leading elsewhere.
  private def self.remove_entry(dir : Int32, name : String, stat : LibC::Stat, max_entries : Int32?) : Nil
    unless directory?(stat)
      raise error("unlink #{name}") if LibSafeFS.unlinkat(dir, name, 0) != 0
      return
    end
    left = max_entries
    device = stat.st_dev
    levels = [] of Level
    current = open_level(dir, name, device)
    begin
      pending, left = clear_level(current, left)
      levels << level(current, name, pending)
      while here = levels.last?
        if child = here.pending.pop?
          inner = open_level(current, child, device)
          LibC.close(current)
          current = inner
          pending, left = clear_level(current, left)
          levels << level(current, child, pending)
          next
        end
        levels.pop
        parent = levels.last?
        if parent.nil?
          raise error("rmdir #{here.name}") if LibSafeFS.unlinkat(dir, here.name, AT_REMOVEDIR) != 0
          break
        end
        above = LibSafeFS.openat(current, "..", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        raise error("open the parent of #{here.name}") if above < 0
        LibC.close(current)
        current = above
        found = fstat(current)
        unless found.st_dev == parent.dev && found.st_ino == parent.ino
          raise Error.new("#{here.name.inspect} was moved while it was removed")
        end
        raise error("rmdir #{here.name}") if LibSafeFS.unlinkat(current, here.name, AT_REMOVEDIR) != 0
      end
    ensure
      LibC.close(current)
    end
  end

  private def self.level(fd : Int32, name : String, pending : Array(String)) : Level
    stat = fstat(fd)
    Level.new(name, stat.st_dev, stat.st_ino, pending)
  end

  private def self.open_level(dir : Int32, name : String, device : LibC::DevT) : Int32
    fd = LibSafeFS.openat(dir, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
    raise error("open #{name}") if fd < 0
    return fd if fstat(fd).st_dev == device
    LibC.close(fd)
    raise Error.new("#{name.inspect} is on another file system")
  end

  private def self.fstat(fd : Int32) : LibC::Stat
    raise error("fstat") if LibC.fstat(fd, out stat) != 0
    stat
  end

  # Unlinks everything in the directory *fd* that is not a directory; the names
  # of its subdirectories, and what is left of *left*.
  private def self.clear_level(fd : Int32, left : Int32?) : {Array(String), Int32?}
    copy = LibSafeFS.openat(fd, ".", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
    raise error("open .") if copy < 0
    handle = LibSafeFS.fdopendir(copy)
    if handle.null?
      errno = Errno.value
      LibC.close(copy)
      raise error("fdopendir", errno)
    end
    names = [] of String
    begin
      while entry = LibC.readdir(handle)
        name = String.new(entry.value.d_name.to_unsafe)
        next if name == "." || name == ".."
        if left
          raise TooLargeError.new("the tree has more entries than allowed") if left <= 0
          left -= 1
        end
        names << name
      end
    ensure
      LibC.closedir(handle) # closes copy
    end
    directories = names.select do |child|
      next false unless stat = lstat(fd, child)
      next true if directory?(stat)
      raise error("unlink #{child}") if LibSafeFS.unlinkat(fd, child, 0) != 0
      false
    end
    {directories, left}
  end

  private def self.error(what : String, errno : Errno = Errno.value) : Error
    Error.new("#{what}: #{errno.message}", errno)
  end
end
