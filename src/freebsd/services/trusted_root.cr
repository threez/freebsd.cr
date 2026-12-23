require "../safe_fs"

module FreeBSD::Services
  # The check the services that write below a jail root share: the root is
  # reached from `/` through real directories only (no symlink), and it and
  # every directory above it belongs to root and cannot be written by group or
  # others. Without that, whoever can change one of them could point the
  # writes at another place.
  module TrustedRoot
    # nil when *path* is trusted, else a fixed reason text
    # (`"untrusted path"`, `"symlink or bad path"`).
    def self.verify(path : String) : String?
      parts = ::FreeBSD::SafeFS.components(path)
      current = ::FreeBSD::SafeFS.open_dir("/")
      begin
        parts.each do |part|
          return "untrusted path" unless trusted_owner?(current)
          child = ::FreeBSD::SafeFS.walk(current, [part])
          LibC.close(current)
          current = child
        end
        trusted_owner?(current) ? nil : "untrusted path" # the jail root itself
      ensure
        LibC.close(current)
      end
    rescue ::FreeBSD::SafeFS::SymlinkError | ::FreeBSD::SafeFS::PathError
      "symlink or bad path"
    end

    private def self.trusted_owner?(fd : Int32) : Bool
      stat = uninitialized LibC::Stat
      raise ::FreeBSD::SafeFS::Error.new("fstat") if LibC.fstat(fd, pointerof(stat)) != 0
      stat.st_uid == 0 && (stat.st_mode & 0o022) == 0
    end
  end
end
