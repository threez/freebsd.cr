module FreeBSD::ACL
  # What an ACL can be read from or written to: a path, or an open file.
  alias Target = String | Path | IO::FileDescriptor

  # :nodoc:
  # Raises `ArgumentError` for a NUL byte in a path or ACL text: libc would
  # read only up to it, so a check on the whole string would not be about
  # what is used.
  def self.check_no_nul!(value : Target | String, what : String = "path") : Nil
    return if value.is_a?(IO::FileDescriptor)
    raise ArgumentError.new("#{what} contains a NUL byte") if value.to_s.byte_index(0_u8)
  end

  # The ACL types a file's file system supports.
  def self.supported_types(target : Target) : Array(Type)
    types = [] of Type
    {% if flag?(:freebsd) %}
      types << Type::Nfs4 if nfs4?(target)
      types.concat([Type::Access, Type::Default]) if posix1e?(target)
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
    types
  end

  # True when the file system of *target* keeps NFSv4 ACLs (ZFS, NFS,
  # UFS with `nfsv4acls`): `pathconf(_PC_ACL_NFS4)`.
  def self.nfs4?(target : Target) : Bool
    {% if flag?(:freebsd) %}
      conf(target, LibACL::PC_ACL_NFS4) > 0
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # True when the file system of *target* keeps POSIX.1e ACLs (UFS with
  # `acls`): `pathconf(_PC_ACL_EXTENDED)`.
  def self.posix1e?(target : Target) : Bool
    {% if flag?(:freebsd) %}
      conf(target, LibACL::PC_ACL_EXTENDED) > 0 && !nfs4?(target)
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # The ACL of *target*: of *type*, by default the NFSv4 ACL where the file
  # system has them and the POSIX.1e access ACL otherwise. A file without
  # an extended ACL gives its trivial one (the mode bits as entries).
  # A symlink in the last component of a path is not followed
  # (`follow: false`, `acl_get_link_np`: a symlink has no ACL, so this
  # raises `NotSupportedError`); pass `follow: true` to read the ACL of what
  # it points at. Raises
  # `NotSupportedError` when the file system keeps no ACL of that type.
  def self.get(target : Target, type : Type? = nil, *, follow : Bool = false) : List
    {% if flag?(:freebsd) %}
      check_no_nul!(target)
      type ||= default_type(target)
      handle = case target
               in IO::FileDescriptor then LibACL.acl_get_fd_np(target.fd, type.value)
               in String, Path
                 follow ? LibACL.acl_get_file(target.to_s, type.value) : LibACL.acl_get_link_np(target.to_s, type.value)
               end
      raise failure(op_name("get", target, follow), target, type) if handle.null?
      Native.read_free(handle)
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # Like `get`, nil when the file system keeps no ACL of that type.
  def self.get?(target : Target, type : Type? = nil, *, follow : Bool = false) : List?
    get(target, type, follow: follow)
  rescue NotSupportedError
    nil
  end

  # Sets the ACL of *target* (a symlink in the last component of a path is
  # not followed unless `follow: true`, as for `get`); *type* defaults to the list's brand (NFSv4
  # or POSIX.1e access). Raises `InvalidError` for an ACL the kernel
  # refuses and `PermissionError` when you do not own the file.
  def self.set(target : Target, list : List, type : Type? = nil, *, follow : Bool = false) : Nil
    {% if flag?(:freebsd) %}
      check_no_nul!(target)
      type ||= list.brand.nfs4? ? Type::Nfs4 : Type::Access
      Native.with_handle(list) do |handle|
        result = case target
                 in IO::FileDescriptor then LibACL.acl_set_fd_np(target.fd, handle, type.value)
                 in String, Path
                   follow ? LibACL.acl_set_file(target.to_s, type.value, handle) : LibACL.acl_set_link_np(target.to_s, type.value, handle)
                 end
        raise failure(op_name("set", target, follow), target, type) if result != 0
      end
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # Removes the extended ACL of *type* from *target*, leaving the mode
  # bits: an NFSv4 file is left with its trivial ACL (`List#strip`, as the
  # kernel has no delete for those, nor for the access ACL of a POSIX.1e
  # file); `Type::Default` removes a directory's default ACL
  # (`acl_delete_*_np`).
  #
  # A path is opened once and read and written through that descriptor, so
  # the ACL that is read is the one that is replaced even if the path is
  # swapped in between (with the default `follow: false` the path is used as is: a
  # symlink itself cannot be opened, so do not delete ACLs in a directory
  # others can write to; `follow: true` opens the path once).
  def self.delete(target : Target, type : Type? = nil, *, follow : Bool = false) : Nil
    {% if flag?(:freebsd) %}
      check_no_nul!(target)
      if follow && !target.is_a?(IO::FileDescriptor)
        return File.open(target.to_s) { |io| delete(io, type) }
      end
      type ||= default_type(target)
      unless type.default?
        # The kernel cannot delete an NFSv4 ACL, nor the access ACL of a
        # POSIX.1e file (EINVAL; only a default ACL can be deleted): setting
        # the trivial one, which is what setfacl -b does, is the same thing.
        return set(target, get(target, type, follow: follow).strip, type, follow: follow)
      end
      result = case target
               in IO::FileDescriptor then LibACL.acl_delete_fd_np(target.fd, type.value)
               in String, Path
                 follow ? LibACL.acl_delete_file_np(target.to_s, type.value) : LibACL.acl_delete_link_np(target.to_s, type.value)
               end
      raise failure(op_name("delete", target, follow), target, type) if result != 0
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # True when the file has an ACL beyond its mode bits: an extended
  # POSIX.1e ACL, or a non-trivial NFSv4 one (`acl_extended_file_np`).
  def self.extended?(path : String | Path, *, follow : Bool = false) : Bool
    {% if flag?(:freebsd) %}
      check_no_nul!(path)
      result = follow ? LibACL.acl_extended_file_np(path.to_s) : LibACL.acl_extended_file_nofollow_np(path.to_s)
      raise Error.from_errno("acl_extended_file_np", path.to_s) if result < 0
      result > 0
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # Parses an ACL from its text form (`acl_from_text`): POSIX.1e
  # (`user::rw-,group::r--,other::r--`) or NFSv4, compact
  # (`owner@:rwxp::allow,user:alice:r:fd:allow`) or verbose
  # (`owner@:read_data/write_data::allow`). Names are looked up in the
  # password and group databases. Raises `InvalidError` for text it does
  # not understand.
  def self.parse(text : String) : List
    {% if flag?(:freebsd) %}
      check_no_nul!(text, "ACL text")
      handle = LibACL.acl_from_text(text)
      raise Error.from_errno("acl_from_text", text.inspect) if handle.null?
      Native.read_free(handle)
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # The POSIX.1e ACL equivalent to the permission bits *mode*
  # (`acl_from_mode_np`).
  def self.from_mode(mode : Int) : List
    {% if flag?(:freebsd) %}
      handle = LibACL.acl_from_mode_np(mode.to_u16 & 0o777)
      raise Error.from_errno("acl_from_mode_np", mode.to_s(8)) if handle.null?
      Native.read_free(handle)
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # The default ACL type of *target*: NFSv4 when its file system has them.
  private def self.default_type(target : Target) : Type
    nfs4?(target) ? Type::Nfs4 : Type::Access
  end

  private def self.op_name(action : String, target : Target, follow : Bool) : String
    suffix = target.is_a?(IO::FileDescriptor) ? "fd_np" : (follow && action != "delete" ? "file" : "link_np")
    suffix = "file_np" if action == "delete" && follow && !target.is_a?(IO::FileDescriptor)
    "acl_#{action}_#{suffix}"
  end

  {% if flag?(:freebsd) %}
    private def self.conf(target : Target, name : Int32) : Int64
      case target
      in IO::FileDescriptor then LibACL.fpathconf(target.fd, name)
      in String, Path       then LibACL.pathconf(target.to_s, name)
      end.to_i64
    end

    # The error for a failed call (errno still set). The kernel answers
    # EINVAL both for an ACL type the file system does not keep and for a
    # malformed ACL; pathconf tells them apart.
    private def self.failure(op : String, target : Target, type : Type) : Error
      errno = Errno.value
      subject = target.is_a?(IO::FileDescriptor) ? "fd #{target.fd}" : target.to_s
      if errno.einval? || errno.eopnotsupp?
        supported = type.nfs4? ? nfs4?(target) : posix1e?(target)
        unless supported
          return NotSupportedError.new(op, "#{op} #{subject}: the file system keeps no #{type.nfs4? ? "NFSv4" : "POSIX.1e"} ACLs (#{errno.message})", errno)
        end
      end
      Error.from_errno(op, subject, errno)
    end
  {% end %}
end
