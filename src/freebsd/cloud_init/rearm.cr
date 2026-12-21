module FreeBSD::CloudInit
  # What `CloudInit.rearm` did, relative to the root.
  record RearmResult, firstboot : Bool, host_keys : Array(String), authorized_keys : Array(String),
    cache : Array(String), hostid : Bool

  # Prepares a cloned disk for another first boot, on a root file system
  # mounted at *root* (`"/"` for the running system, or the mount point of
  # the clone; no ssh needed):
  #
  # - creates `/firstboot`: the rc scripts with `KEYWORD: firstboot`
  #   (nuageinit, growfs, ...) only run, once, when it exists. This is the
  #   only trigger: a new `instance-id` in the seed does not start a second
  #   first boot.
  # - removes `/etc/ssh/ssh_host_*`, so sshd generates new host keys (or
  #   nuageinit installs `ssh_keys`).
  # - removes `authorized_keys` of root and of the users in `/home`, so the
  #   keys of the previous seed do not stay (nuageinit adds the new ones).
  # - removes `/var/cache/nuageinit/*` (generated bootcmds/runcmds scripts).
  # - with `hostid: true` also `/etc/hostid` and `/etc/hostid_saved` (the
  #   hostid(7) rc script generates new ones).
  #
  # **The root may be hostile.** Every path is walked below *root* one
  # directory at a time with `openat(2)` and removed with `unlinkat(2)`
  # (`FreeBSD::SafeFS`): a symlink in the clone that points out of the root
  # (`home/x -> /root`, `etc/ssh -> /etc/ssh`, an absolute `/firstboot` link)
  # is never followed. Relative symlinks that stay inside the root (the
  # stock `/home -> usr/home`) work; anything else raises
  # `FreeBSD::SafeFS::SymlinkError` (a `SafeFS::Error`) and rearm stops,
  # leaving the host untouched (entries handled before it stay removed).
  # `/firstboot` is written last, so a failed rearm does not arm the clone.
  #
  # Needs write access to the root. Idempotent. Rebooting still needs
  # `nuageinit_enable="YES"` in rc.conf (set in the BASIC-CLOUDINIT
  # images), and the seed attached on the next boot.
  def self.rearm(root : String = "/", *, host_keys : Bool = true, authorized_keys : Bool = true,
                 clean_cache : Bool = true, hostid : Bool = false) : RearmResult
    unless root.byte_index(0_u8).nil? && File.directory?(root)
      raise ValidationError.new("root #{root.inspect} is not a directory")
    end
    removed_keys = [] of String
    removed_authorized = [] of String
    removed_cache = [] of String

    if host_keys
      each_child(root, "etc/ssh") do |name, directory|
        next if directory || !name.starts_with?("ssh_host_")
        removed_keys << remove(root, "etc/ssh/#{name}")
      end
    end

    if authorized_keys
      homes = ["root"]
      each_child(root, "home") do |name, directory|
        # Real directories and symlinks (checked by the walk below); a
        # plain file in /home is not a home.
        homes << "home/#{name}" if directory.nil? || directory
      end
      homes.each do |home|
        path = "#{home}/.ssh/authorized_keys"
        removed_authorized << "/#{path}" if remove?(root, path)
      end
    end

    if clean_cache
      each_child(root, "var/cache/nuageinit") do |name, _directory|
        removed_cache << remove(root, "var/cache/nuageinit/#{name}")
      end
    end

    if hostid
      ["etc/hostid", "etc/hostid_saved"].each { |name| remove?(root, name) }
    end

    SafeFS.write_file(root, "firstboot", "", mode: 0o644, resolve: SafeFS::Resolve::Beneath)
    RearmResult.new(true, removed_keys, removed_authorized, removed_cache, hostid)
  end

  # Yields the entries of the directory *path* below *root* (nothing when it
  # does not exist) with whether each is a directory: true, false, or nil
  # for a symlink. The directory is opened through the safe walk, so a
  # symlink on the way raises `SafeFS::SymlinkError`.
  private def self.each_child(root : String, path : String, & : String, Bool? ->) : Nil
    names = child_names(root, path) || return
    names.each { |name, directory| yield name, directory }
  end

  private def self.child_names(root : String, path : String) : Array({String, Bool?})?
    root_fd = SafeFS.open_dir(root)
    begin
      dir = begin
        SafeFS.walk(root_fd, SafeFS.components(path), resolve: SafeFS::Resolve::Beneath)
      rescue ex : SafeFS::Error
        return if missing?(ex)
        raise ex
      end
    ensure
      LibC.close(root_fd)
    end
    begin
      names = [] of String
      listing = SafeFS::LibSafeFS.dup(dir)
      raise SafeFS::Error.new("dup: #{Errno.value.message}", Errno.value) if listing < 0
      handle = SafeFS::LibSafeFS.fdopendir(listing)
      if handle.null?
        LibC.close(listing)
        raise SafeFS::Error.new("fdopendir #{path}: #{Errno.value.message}", Errno.value)
      end
      begin
        while entry = LibC.readdir(handle)
          name = String.new(entry.value.d_name.to_unsafe)
          names << name unless name == "." || name == ".."
        end
      ensure
        LibC.closedir(handle)
      end
      names.map do |child|
        stat = SafeFS.lstat(dir, child)
        kind = if stat.nil?
                 false
               elsif SafeFS.symlink?(stat)
                 nil
               else
                 SafeFS.directory?(stat)
               end
        {child, kind}
      end
    ensure
      LibC.close(dir)
    end
  end

  # ENOENT while walking: the directory is simply not there.
  private def self.missing?(error : SafeFS::Error) : Bool
    !error.is_a?(SafeFS::SymlinkError) && (error.errno.try(&.enoent?) || false)
  end

  # Removes *path* below *root* (a file, symlink or directory; symlinks are
  # unlinked, never followed). false when it is not there.
  private def self.remove?(root : String, path : String) : Bool
    SafeFS.remove_tree(root, path, resolve: SafeFS::Resolve::Beneath)
  rescue ex : SafeFS::Error
    raise ex unless missing?(ex)
    false
  end

  private def self.remove(root : String, path : String) : String
    remove?(root, path)
    "/#{path}"
  end
end
