require "./api"
require "./policy"
require "../../devfs"
require "../../mount"
require "../../safe_fs"

module FreeBSD::Services::Mount
  # The mount service: wraps `FreeBSD::Mount` (nmount, unmount, the mount
  # table) and `FreeBSD::SafeFS`. It runs as a root process without
  # `cap_enter` (nmount(2) needs root and the filesystem namespace). Every
  # request is checked by the `Policy` first; paths must be clean, below the
  # policy's prefixes, free of symlinks and reached through directories only
  # root can change, and a mount is only unmounted when the policy would have
  # allowed it.
  #
  # ```
  # policy = FreeBSD::Services::Mount::Policy.new(
  #   source_prefixes: ["/tank/shares"], target_prefixes: ["/jails"],
  #   types: %w[nullfs linprocfs linsysfs devfs fdescfs tmpfs], max_mounts: 64, linux: true)
  # server = FreeBSD::Services::Mount::Server.new(policy)
  # ```
  class Server < Api::Handler
    getter policy : Policy

    def initialize(@policy : Policy = Policy.new)
      @lock = Mutex.new
    end

    def nullfs(source : String, target : String, read_only : Bool) : Bool
      raise Api::Denied.new(reason: "nullfs") unless @policy.allows?("nullfs")
      source = @policy.source!(source)
      target = @policy.target!(target)
      @lock.synchronize do
        guarded("nullfs") do
          trusted_directory!(source)
          trusted_directory!(target)
          if live = ::FreeBSD::Mount.find(target)
            next false if live.type == "nullfs" && live.from == source && live.read_only? == read_only
            raise Api::Denied.new(reason: "occupied")
          end
          check_limit
          spec = ::FreeBSD::Mount::Spec.nullfs(source, target, read_only: read_only)
          harden(spec).mount
          true
        end
      end
    end

    def linux(root : String) : Int32
      raise Api::Denied.new(reason: "linux") unless @policy.linux?
      root = @policy.target!(root)
      mounted = 0
      @lock.synchronize do
        guarded("linux") do
          trusted_directory!(root)
          @policy.linux_targets(root).each do |type, target|
            ::FreeBSD::SafeFS.mkdir_p(root, target[root.bytesize..], mode: 0o755)
            trusted_directory!(target)
            if live = ::FreeBSD::Mount.find(target)
              raise Api::Denied.new(reason: "occupied") unless live.type == type
              next
            end
            check_limit
            type == "devfs" ? mount_devfs(target) : harden(linux_spec(type, target)).mount
            mounted += 1
          end
        end
      end
      mounted
    end

    def unmount(target : String) : Bool
      target = @policy.target!(target)
      @lock.synchronize do
        guarded("unmount") do
          live = ::FreeBSD::Mount.find(target) || next false
          raise Api::Denied.new(reason: "not owned") unless owned?(live)
          release(live)
          true
        end
      end
    end

    def unmount_all(under : String) : Int32
      under = @policy.under!(under)
      @lock.synchronize do
        guarded("unmount_all") do
          count = 0
          owned_below(under).sort_by { |live| -live.path.bytesize }.each do |live|
            release(live)
            count += 1
          end
          count
        end
      end
    end

    def mounts(under : String) : Array(Entry)
      under = @policy.under!(under)
      guarded("mounts") do
        owned_below(under).map { |live| Entry.new(live.path, live.type, live.from || "", live.read_only?) }
      end
    end

    private def linux_spec(type : String, target : String) : ::FreeBSD::Mount::Spec
      case type
      when "fdescfs" then ::FreeBSD::Mount::Spec.fdescfs(target).option("linrdlnk")
      when "tmpfs"   then ::FreeBSD::Mount::Spec.tmpfs(target, size: @policy.shm_size, mode: 0o1777)
      else                ::FreeBSD::Mount::Spec.new(type, target, type)
      end
    end

    # The kernel does not filter a devfs that the host mounts below a jail:
    # without a ruleset, root in the jail can use every device of the host.
    # `Policy::DEVFS_RULESET` hides all but the harmless ones, and also `shm`,
    # which the tmpfs is mounted on.
    private def mount_devfs(target : String) : Nil
      # A ruleset without rules hides nothing.
      if ::FreeBSD::Devfs.ruleset(Policy::DEVFS_RULESET).rules.empty?
        STDERR.puts "mount service: devfs ruleset #{Policy::DEVFS_RULESET} is not loaded (service devfs start)"
        raise Api::Failed.new(operation: "devfs ruleset")
      end
      harden(::FreeBSD::Mount::Spec.devfs(target, ruleset: Policy::DEVFS_RULESET)).mount
      begin
        ::FreeBSD::Devfs.apply(::FreeBSD::Devfs::Rule.new("shm", unhide: true), to: target)
      rescue ex
        ::FreeBSD::Mount.unmount(target)
        raise ex
      end
    end

    # What every mount of the service carries.
    private def harden(spec : ::FreeBSD::Mount::Spec) : ::FreeBSD::Mount::Spec
      spec.nosuid.nocover
      spec.noexec if @policy.noexec?
      spec
    end

    private def release(live : ::FreeBSD::Mount::MountPoint) : Nil
      ::FreeBSD::Mount.unmount(live.path)
    rescue ::FreeBSD::Mount::BusyError
      raise Api::Busy.new(target: live.path)
    end

    private def owned?(live : ::FreeBSD::Mount::MountPoint) : Bool
      @policy.owns?(live.path, live.type, live.from || "")
    end

    private def owned_below(under : String) : Array(::FreeBSD::Mount::MountPoint)
      ::FreeBSD::Mount.all.select do |live|
        (live.path == under || live.path.starts_with?("#{under}/")) && owned?(live)
      end
    end

    private def check_limit : Nil
      raise Api::LimitExceeded.new(limit: "mounts") if ::FreeBSD::Mount.all.count { |live| owned?(live) } >= @policy.max_mounts
    end

    # *path* is reached from `/` through real directories only (no symlink),
    # every directory above it belongs to root and cannot be written by group
    # or others, and *path* itself is a directory. Without that, whoever can
    # change a parent could point the mount at another place between this
    # check and nmount(2).
    private def trusted_directory!(path : String) : Nil
      parts = ::FreeBSD::SafeFS.components(path)
      current = ::FreeBSD::SafeFS.open_dir("/")
      begin
        parts.each do |part|
          trusted_owner!(current, path) # every directory above the target
          child = ::FreeBSD::SafeFS.walk(current, [part])
          LibC.close(current)
          current = child
        end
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
      STDERR.puts "mount service: untrusted directory above #{path}"
      raise Api::Denied.new(reason: "untrusted path")
    end

    private def guarded(operation : String, &)
      yield
    rescue ex : Api::Denied | Api::Invalid | Api::LimitExceeded | Api::Busy | Api::Failed
      raise ex
    rescue ex
      STDERR.puts "mount service: #{operation}: #{ex.class}: #{ex.message}"
      raise Api::Failed.new(operation: operation)
    end
  end
end
