require "digest/sha256"
require "./api"
require "./policy"
require "../../safe_fs"

module FreeBSD::Services::Files
  # The files service: wraps `FreeBSD::SafeFS`. It runs as a root process
  # without `cap_enter` (it writes files owned by other users below jail
  # directories). Every request is validated by the `Policy` before anything
  # is touched; the jail root and every directory above it must belong to
  # root and not be writable by group or others, and below the root nothing is
  # followed through a symlink.
  #
  # ```
  # rule = FreeBSD::Services::Files::Rule.new(/etc\/nginx\/[a-z0-9._-]+\.conf/, [0o644], [{0, 0}], 65536, true)
  # policy = FreeBSD::Services::Files::Policy.new(["/jails"], [rule])
  # server = FreeBSD::Services::Files::Server.new(policy)
  # ```
  class Server < Api::Handler
    getter policy : Policy

    def initialize(@policy : Policy = Policy.new)
      @lock = Mutex.new
    end

    def install(root : String, path : String, content : Bytes, mode : Int32, uid : Int32, gid : Int32) : Bool
      root = @policy.root!(root)
      path = @policy.path!(path)
      rule = @policy.check!(path, content.size, mode, uid, gid)
      @lock.synchronize do
        guarded("install") do
          trusted_directory!(root)
          next false if unchanged?(root, path, content, mode, uid, gid, rule)
          ::FreeBSD::SafeFS.write_file(root, path, content, mode: mode, owner: {uid, gid}, create: rule.create_parents)
          true
        end
      end
    end

    def remove(root : String, path : String) : Bool
      root = @policy.root!(root)
      path = @policy.path!(path)
      @policy.rule!(path)
      @lock.synchronize do
        guarded("remove") do
          trusted_directory!(root)
          existing = existing_stat(root, path) || next false
          raise Api::Denied.new(reason: "not a regular file") unless ::FreeBSD::SafeFS.regular?(existing)
          ::FreeBSD::SafeFS.unlink(root, path)
        end
      end
    end

    def digest(root : String, path : String) : String?
      root = @policy.root!(root)
      path = @policy.path!(path)
      rule = @policy.rule!(path)
      @lock.synchronize do
        guarded("digest") do
          trusted_directory!(root)
          next unless existing_stat(root, path) # also when a parent directory is missing
          content = ::FreeBSD::SafeFS.read_file(root, path, max: rule.max_size)
          content && ::Digest::SHA256.hexdigest(content)
        end
      end
    end

    # The file exists already with this content, mode and owner.
    private def unchanged?(root : String, path : String, content : Bytes, mode : Int32, uid : Int32, gid : Int32, rule : Rule) : Bool
      stat = existing_stat(root, path)
      return false unless stat && ::FreeBSD::SafeFS.regular?(stat)
      return false unless (stat.st_mode & 0o7777) == mode && stat.st_uid == uid && stat.st_gid == gid
      current = ::FreeBSD::SafeFS.read_file(root, path, max: rule.max_size)
      !current.nil? && current.to_slice == content
    end

    # The status of *path* without following it, nil when it (or a parent
    # directory) is missing.
    private def existing_stat(root : String, path : String) : LibC::Stat?
      ::FreeBSD::SafeFS.with_parent(root, path) { |dir, name| ::FreeBSD::SafeFS.lstat(dir, name) }
    rescue ex : ::FreeBSD::SafeFS::Error
      raise ex if ex.is_a?(::FreeBSD::SafeFS::SymlinkError) || ex.is_a?(::FreeBSD::SafeFS::PathError)
      nil
    end

    # *path* is reached from `/` through real directories only (no symlink),
    # and every directory above it belongs to root and cannot be written by
    # group or others. Without that, whoever can change a parent could point
    # the writes at another place.
    private def trusted_directory!(path : String) : Nil
      parts = ::FreeBSD::SafeFS.components(path)
      current = ::FreeBSD::SafeFS.open_dir("/")
      begin
        parts.each do |part|
          trusted_owner!(current, path)
          child = ::FreeBSD::SafeFS.walk(current, [part])
          LibC.close(current)
          current = child
        end
        trusted_owner!(current, path) # the jail root itself
      ensure
        LibC.close(current)
      end
    rescue ::FreeBSD::SafeFS::SymlinkError | ::FreeBSD::SafeFS::PathError
      raise Api::Denied.new(reason: "symlink or bad path")
    end

    private def trusted_owner!(fd : Int32, path : String) : Nil
      stat = uninitialized LibC::Stat
      raise Api::Failed.new(operation: "stat") if LibC.fstat(fd, pointerof(stat)) != 0
      return if stat.st_uid == 0 && (stat.st_mode & 0o022) == 0
      STDERR.puts "files service: untrusted directory at or above #{path}"
      raise Api::Denied.new(reason: "untrusted path")
    end

    private def guarded(operation : String, &)
      yield
    rescue ex : Api::Denied | Api::Invalid | Api::LimitExceeded | Api::Failed
      raise ex
    rescue ex : ::FreeBSD::SafeFS::SymlinkError | ::FreeBSD::SafeFS::NotRegularError | ::FreeBSD::SafeFS::PathError | ::FreeBSD::SafeFS::TooLargeError
      STDERR.puts "files service: #{operation}: #{ex.class}: #{ex.message}"
      raise Api::Denied.new(reason: "not a regular file or symlink in the way")
    rescue ex
      STDERR.puts "files service: #{operation}: #{ex.class}: #{ex.message}"
      raise Api::Failed.new(operation: operation)
    end
  end
end
