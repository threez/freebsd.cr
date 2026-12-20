# Write a file only when its content changes.
#
# Shared by the provisioning modules (rc.conf, unbound and rc scripts):
# rewriting an identical file would bump its mtime and make services
# reload for nothing.
#
# ```
# require "freebsd/atomic_file"
#
# FreeBSD::AtomicFile.write_if_changed("/etc/rc.conf", text) # => true if written
# ```
module FreeBSD::AtomicFile
  # Writes *content* to *path* unless it already holds exactly that.
  # Returns true when the file was (re)written.
  #
  # The write goes to a temporary file in the same directory and is
  # renamed over *path*, so readers never see a partial file. The mode of
  # an existing file is kept; a new file gets *mode* (default 0644). The
  # owner of an existing file is kept when the process may set it.
  def self.write_if_changed(path : String, content : String, mode : (Int32 | File::Permissions)? = nil) : Bool
    info = File.info?(path)
    return false if info && info.file? && File.read(path) == content

    perm = case mode
           in Nil               then info ? info.permissions : File::Permissions.new(0o644)
           in Int32             then File::Permissions.new(mode)
           in File::Permissions then mode
           end
    tmp = "#{path}.#{Process.pid}.#{Random::Secure.hex(4)}.tmp"
    begin
      File.write(tmp, content, perm: perm)
      File.chmod(tmp, perm) # File.write is subject to the umask
      File.chown(tmp, info.owner_id.to_i, info.group_id.to_i) if info rescue nil
      File.rename(tmp, path)
    ensure
      File.delete(tmp) if File.exists?(tmp)
    end
    true
  end
end
