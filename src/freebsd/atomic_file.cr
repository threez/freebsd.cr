require "./safe_fs"

# Write a file only when its content changes, atomically and without being
# fooled by symlinks or by other writers in the directory.
#
# Shared by every module that edits a configuration file (rc.conf, fstab,
# loader.conf, unbound zones, cloud-init seeds): rewriting an identical file
# would bump its mtime and make services reload for nothing, and a torn or
# redirected write to `/etc` is a system-level failure. See THREAT.md
# (CORE-4).
#
# ```
# require "freebsd/atomic_file"
#
# FreeBSD::AtomicFile.write_if_changed("/etc/rc.conf", text)                    # host file
# FreeBSD::AtomicFile.write_if_changed("etc/rc.conf", text, root: "/jails/web") # below a root
# ```
#
# What it guarantees:
#
# - The last component is never followed: a symlink at *path* raises
#   `SafeFS::SymlinkError` (pass `follow_symlinks: true` for a host path whose
#   symlink you trust: it is resolved once and the target is written), and
#   anything that is not a regular file raises `SafeFS::NotRegularError`.
# - With *root*, *path* is taken below it and walked with `openat(2)` without
#   following symlinks or `..` (`SafeFS`), so an untrusted root (a guest disk)
#   cannot redirect the write outside itself.
# - The temporary file is created exclusively (`O_EXCL | O_NOFOLLOW`) with mode
#   0600, then `fchmod`/`fchown` through the descriptor, written, `fsync`ed,
#   renamed over the target, and the directory is `fsync`ed: a crash leaves the
#   old or the new file, never an empty one.
# - A failed `fchown` is an error (it used to be swallowed); an unchanged
#   owner is not touched.
# - An existing file keeps its mode and owner. Hard links to the old file are
#   not modified (the name points to a new file afterwards).
#
# Not covered: two processes updating the same file concurrently each read,
# change and write: the last one wins. Serialize them yourself (a lock on a
# file you own), as sysrc(8) does not either.
module FreeBSD::AtomicFile
  # Writes *content* to *path* unless it already holds exactly that (and has
  # *mode*, when given). Returns
  # true when the file was (re)written. A new file gets *mode* (default 0644;
  # an existing file keeps its own unless *mode* is given). *owner* is
  # `{uid, gid}` for a new file; an existing one keeps its owner.
  # ameba:disable Metrics/CyclomaticComplexity
  def self.write_if_changed(path : String, content : String, mode : (Int32 | File::Permissions)? = nil, *,
                            root : String? = nil, owner : {Int, Int}? = nil,
                            follow_symlinks : Bool = false, create_parents : Bool = false, sync : Bool = true) : Bool
    SafeFS.check_string!(path)
    if follow_symlinks
      raise SafeFS::PathError.new("follow_symlinks cannot be used with root:") if root
      path = resolve_last(path)
    end
    requested = case mode
                in Nil               then nil
                in Int32             then mode
                in File::Permissions then mode.value.to_i32
                end
    SafeFS.with_parent(root, path, create: create_parents) do |dir, name|
      existing = SafeFS.lstat(dir, name)
      if existing
        raise SafeFS::SymlinkError.new("#{path.inspect} is a symlink") if SafeFS.symlink?(existing)
        raise SafeFS::NotRegularError.new("#{path.inspect} is not a regular file") unless SafeFS.regular?(existing)
        if existing.st_size == content.bytesize
          current = SafeFS.read_file(root, path, max: content.bytesize + 1)
          next false if current == content && (requested.nil? || (existing.st_mode & 0o7777) == requested)
        end
      end
      perm = requested || (existing ? (existing.st_mode & 0o7777).to_i32 : 0o644)
      owner_of = existing ? {existing.st_uid.to_i, existing.st_gid.to_i} : owner
      SafeFS.replace_file(dir, name, content.to_slice, mode: perm, owner: owner_of, sync: sync)
      true
    end
  end

  # *path* with a symlink in its last component resolved once (the host
  # directory is trusted: this is for `/etc/rc.conf -> /usr/local/etc/rc.conf`).
  private def self.resolve_last(path : String) : String
    info = File.info?(path, follow_symlinks: false)
    return path unless info && info.symlink?
    target = File.realpath(path)
    check = File.info?(target, follow_symlinks: false)
    raise SafeFS::SymlinkError.new("#{path.inspect} resolves to a symlink chain") if check && check.symlink?
    target
  end
end
