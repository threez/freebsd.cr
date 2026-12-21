require "../safe_fs"

module FreeBSD::Users
  # Copies a skeleton directory (`/usr/share/skel`) into a new home through
  # descriptors, so a hostile skeleton cannot leak or redirect anything:
  #
  # - only regular files and directories are copied; symlinks, devices and
  #   FIFOs are skipped, never followed (a `dot.profile -> /etc/master.passwd`
  #   does not put the hash file into the home);
  # - sources are opened `O_NOFOLLOW | O_NONBLOCK`, targets `O_EXCL | O_NOFOLLOW`
  #   (an existing entry is left alone) and given to the user with
  #   `fchown` before any content is written;
  # - file modes lose setuid, setgid and sticky bits; nesting is limited.
  #
  # A leading `dot.` in a top-level name becomes `.` as in adduser(8).
  # :nodoc:
  module SkelCopy
    MAX_DEPTH = 16

    # Copies the entries of the directory *src* into the directory *dst*.
    def self.copy_tree(src : Int32, dst : Int32, uid : UInt32, gid : UInt32, depth : Int32 = 0) : Nil
      raise InvalidError.new("skel", "skeleton nested deeper than #{MAX_DEPTH}") if depth > MAX_DEPTH
      entries(src).each do |entry|
        stat = SafeFS.lstat(src, entry)
        next unless stat
        target = depth == 0 ? entry.sub(/\Adot\./, ".") : entry
        next if target.includes?('/')
        if SafeFS.regular?(stat)
          copy_file(src, entry, dst, target, stat, uid, gid)
        elsif SafeFS.directory?(stat)
          copy_dir(src, entry, dst, target, stat, uid, gid, depth)
        end
      end
    end

    private def self.copy_file(src : Int32, name : String, dst : Int32, target : String, stat : LibC::Stat, uid : UInt32, gid : UInt32) : Nil
      from = SafeFS::LibSafeFS.openat(src, name, SafeFS::O_RDONLY | SafeFS::O_NOFOLLOW | SafeFS::O_NONBLOCK | SafeFS::O_CLOEXEC)
      return if from < 0
      begin
        mode = (stat.st_mode & 0o777).to_i32
        to = SafeFS::LibSafeFS.openat(dst, target, SafeFS::O_WRONLY | SafeFS::O_CREAT | SafeFS::O_EXCL | SafeFS::O_NOFOLLOW | SafeFS::O_CLOEXEC, 0o600)
        return if to < 0 # exists already (or cannot be made): leave it
        begin
          LibC.fchown(to, uid, gid)
          LibC.fchmod(to, mode.to_u16)
          buffer = Bytes.new(16384)
          loop do
            n = LibC.read(from, buffer.to_unsafe, buffer.size)
            if n < 0
              next if Errno.value.eintr?
              raise SystemError.new("skel", "read #{name}: #{Errno.value.message}", Errno.value)
            end
            break if n == 0
            written = 0
            while written < n
              w = LibC.write(to, buffer.to_unsafe + written, n - written)
              if w < 0
                next if Errno.value.eintr?
                raise SystemError.new("skel", "write #{target}: #{Errno.value.message}", Errno.value)
              end
              written += w
            end
          end
        ensure
          LibC.close(to)
        end
      ensure
        LibC.close(from)
      end
    end

    private def self.copy_dir(src : Int32, name : String, dst : Int32, target : String, stat : LibC::Stat, uid : UInt32, gid : UInt32, depth : Int32) : Nil
      mode = (stat.st_mode & 0o777).to_i32
      return if SafeFS::LibSafeFS.mkdirat(dst, target, 0o700) != 0 # exists already: leave it
      flags = SafeFS::O_RDONLY | SafeFS::O_DIRECTORY | SafeFS::O_NOFOLLOW | SafeFS::O_CLOEXEC
      child_dst = SafeFS::LibSafeFS.openat(dst, target, flags)
      return if child_dst < 0
      begin
        child_src = SafeFS::LibSafeFS.openat(src, name, flags)
        return if child_src < 0
        begin
          LibC.fchown(child_dst, uid, gid)
          copy_tree(child_src, child_dst, uid, gid, depth + 1)
          LibC.fchmod(child_dst, mode.to_u16)
        ensure
          LibC.close(child_src)
        end
      ensure
        LibC.close(child_dst)
      end
    end

    # The names in the directory *fd* (a duplicate is read, *fd* stays open).
    def self.entries(fd : Int32) : Array(String)
      copy = SafeFS::LibSafeFS.openat(fd, ".", SafeFS::O_RDONLY | SafeFS::O_DIRECTORY | SafeFS::O_CLOEXEC)
      return [] of String if copy < 0
      handle = SafeFS::LibSafeFS.fdopendir(copy)
      if handle.null?
        LibC.close(copy)
        return [] of String
      end
      names = [] of String
      begin
        while entry = LibC.readdir(handle)
          name = String.new(entry.value.d_name.to_unsafe)
          names << name unless name == "." || name == ".."
        end
      ensure
        LibC.closedir(handle)
      end
      names.sort!
    end
  end
end
