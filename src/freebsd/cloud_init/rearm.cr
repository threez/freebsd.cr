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
  # Needs write access to the root. Idempotent. Rebooting still needs
  # `nuageinit_enable="YES"` in rc.conf (set in the BASIC-CLOUDINIT
  # images), and the seed attached on the next boot.
  def self.rearm(root : String = "/", *, host_keys : Bool = true, authorized_keys : Bool = true,
                 clean_cache : Bool = true, hostid : Bool = false) : RearmResult
    unless File.directory?(root)
      raise ValidationError.new("root #{root.inspect} is not a directory")
    end
    removed_keys = [] of String
    removed_authorized = [] of String
    removed_cache = [] of String

    if host_keys
      ssh_dir = File.join(root, "etc/ssh")
      each_child(ssh_dir) do |name|
        next unless name.starts_with?("ssh_host_")
        removed_keys << remove(File.join(ssh_dir, name), root)
      end
    end

    if authorized_keys
      homes = [File.join(root, "root")]
      each_child(File.join(root, "home")) { |name| homes << File.join(root, "home", name) }
      homes.each do |home|
        path = File.join(home, ".ssh/authorized_keys")
        removed_authorized << remove(path, root) if File.exists?(path) || File.symlink?(path)
      end
    end

    if clean_cache
      cache = File.join(root, "var/cache/nuageinit")
      each_child(cache) { |name| removed_cache << remove(File.join(cache, name), root) }
    end

    if hostid
      ["etc/hostid", "etc/hostid_saved"].each do |name|
        path = File.join(root, name)
        remove(path, root) if File.exists?(path)
      end
    end

    File.write(File.join(root, "firstboot"), "")
    RearmResult.new(true, removed_keys, removed_authorized, removed_cache, hostid)
  end

  private def self.each_child(dir : String, & : String ->) : Nil
    return unless File.directory?(dir)
    Dir.each_child(dir) { |name| yield name }
  end

  private def self.remove(path : String, root : String) : String
    File.delete(path)
    path.lchop(root.chomp('/'))
  end
end
