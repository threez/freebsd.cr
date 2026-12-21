module FreeBSD::ExtAttr
  # An attribute namespace (extattr(9)).
  enum Namespace
    # Ordinary data, subject to the file's permissions.
    User = 1
    # Kernel and root data (ACLs on UFS, MAC labels, …).
    System = 2

    # `"user"` or `"system"` (as getextattr(8) takes them).
    def self.parse?(text : String) : Namespace?
      case text
      when "user"   then User
      when "system" then System
      end
    end

    # The name getextattr(8) uses.
    def to_s(io : IO) : Nil
      io << to_s
    end

    # The name getextattr(8) uses.
    def to_s : String
      user? ? "user" : "system"
    end
  end

  # What an attribute can be read from or written to: a path, or an open
  # file.
  alias Target = String | Path | IO::FileDescriptor

  # The value of attribute *name* in *namespace* of *target*; raises
  # `NoAttributeError` when there is none. A symlink in the last
  # component of a path is not followed by default (`follow: false`, the
  # `extattr_*_link` calls act on the link itself, and the `user` namespace
  # refuses them); pass `follow: true` to act on the file it points to.
  # The same holds for every call with a path here.
  def self.get(target : Target, namespace : Namespace, name : String, *, follow : Bool = false) : Bytes
    get?(target, namespace, name, follow: follow) ||
      raise NoAttributeError.new("extattr_get", "extattr_get #{describe(target)} #{namespace}.#{name}: no such attribute", nil)
  end

  # Like `get`, nil when there is no such attribute.
  def self.get?(target : Target, namespace : Namespace, name : String, *, follow : Bool = false) : Bytes?
    {% if flag?(:freebsd) %}
      op = op_name("get", target, follow)
      # The size can change between the two calls; read again when the
      # buffer may have been too small (the kernel truncates silently).
      loop do
        size = call_get(target, namespace, name, follow, Pointer(UInt8).null, 0)
        if size < 0
          return nil if Errno.value.value == Error::ENOATTR
          raise Error.from_errno(op, "#{describe(target)} #{namespace}.#{name}")
        end
        buffer = Bytes.new(size + 1)
        read = call_get(target, namespace, name, follow, buffer.to_unsafe, buffer.size)
        if read < 0
          return nil if Errno.value.value == Error::ENOATTR
          raise Error.from_errno(op, "#{describe(target)} #{namespace}.#{name}")
        end
        return buffer[0, read] if read <= size
      end
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # The value as a string (UTF-8 assumed); raises `NoAttributeError`.
  def self.get_string(target : Target, namespace : Namespace, name : String, *, follow : Bool = false) : String
    String.new(get(target, namespace, name, follow: follow))
  end

  # The value as a string, or nil.
  def self.get_string?(target : Target, namespace : Namespace, name : String, *, follow : Bool = false) : String?
    get?(target, namespace, name, follow: follow).try { |bytes| String.new(bytes) }
  end

  # True when *target* has attribute *name* in *namespace*.
  def self.has?(target : Target, namespace : Namespace, name : String, *, follow : Bool = false) : Bool
    names = list(target, namespace, follow: follow)
    names.includes?(name)
  end

  # Sets attribute *name* to *value*, creating or replacing it. Returns the
  # number of bytes written.
  def self.set(target : Target, namespace : Namespace, name : String, value : String | Bytes, *, follow : Bool = false) : Int32
    {% if flag?(:freebsd) %}
      bytes = value.is_a?(String) ? value.to_slice : value
      written = call_set(target, namespace, name, follow, bytes.to_unsafe, bytes.size)
      raise Error.from_errno(op_name("set", target, follow), "#{describe(target)} #{namespace}.#{name}") if written < 0
      written.to_i32
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # Removes attribute *name*; raises `NoAttributeError` when there is none.
  def self.delete(target : Target, namespace : Namespace, name : String, *, follow : Bool = false) : Nil
    delete?(target, namespace, name, follow: follow) ||
      raise NoAttributeError.new("extattr_delete", "extattr_delete #{describe(target)} #{namespace}.#{name}: no such attribute", nil)
  end

  # Removes attribute *name*; false when there was none.
  def self.delete?(target : Target, namespace : Namespace, name : String, *, follow : Bool = false) : Bool
    {% if flag?(:freebsd) %}
      return true if call_delete(target, namespace, name, follow) == 0
      return false if Errno.value.value == Error::ENOATTR
      raise Error.from_errno(op_name("delete", target, follow), "#{describe(target)} #{namespace}.#{name}")
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # The names of the attributes in *namespace* (lsextattr(8)).
  def self.list(target : Target, namespace : Namespace, *, follow : Bool = false) : Array(String)
    {% if flag?(:freebsd) %}
      op = op_name("list", target, follow)
      loop do
        size = call_list(target, namespace, follow, Pointer(UInt8).null, 0)
        raise Error.from_errno(op, "#{describe(target)} #{namespace}") if size < 0
        return [] of String if size == 0
        buffer = Bytes.new(size + 256)
        read = call_list(target, namespace, follow, buffer.to_unsafe, buffer.size)
        raise Error.from_errno(op, "#{describe(target)} #{namespace}") if read < 0
        return parse_list(buffer[0, read]) if read < buffer.size
      end
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # Every attribute of *namespace* with its value. An attribute removed
  # between listing and reading is left out.
  def self.all(target : Target, namespace : Namespace, *, follow : Bool = false) : Hash(String, Bytes)
    result = {} of String => Bytes
    list(target, namespace, follow: follow).each do |name|
      if value = get?(target, namespace, name, follow: follow)
        result[name] = value
      end
    end
    result
  end

  # Decodes the list extattr_list(2) returns: for each attribute one byte
  # with the length of its name, then the name (not NUL terminated).
  def self.parse_list(data : Bytes) : Array(String)
    names = [] of String
    i = 0
    while i < data.size
      length = data[i].to_i
      i += 1
      raise Error.new("extattr_list", "extattr_list: truncated attribute list") if i + length > data.size
      names << String.new(data[i, length])
      i += length
    end
    names
  end

  # :nodoc:
  # Raises `ArgumentError` for a NUL byte in the path or the attribute name:
  # the kernel would read only up to it.
  def self.check_no_nul!(target : Target, name : String? = nil) : Nil
    raise ArgumentError.new("path contains a NUL byte") if !target.is_a?(IO::FileDescriptor) && target.to_s.byte_index(0_u8)
    raise ArgumentError.new("attribute name contains a NUL byte") if name && name.byte_index(0_u8)
  end

  private def self.describe(target : Target) : String
    target.is_a?(IO::FileDescriptor) ? "fd #{target.fd}" : target.to_s
  end

  private def self.op_name(action : String, target : Target, follow : Bool) : String
    "extattr_#{action}_#{target.is_a?(IO::FileDescriptor) ? "fd" : (follow ? "file" : "link")}"
  end

  {% if flag?(:freebsd) %}
    private def self.call_get(target : Target, ns : Namespace, name : String, follow : Bool, data : UInt8*, size : Int) : Int64
      check_no_nul!(target, name)
      case target
      in IO::FileDescriptor then LibExtAttr.extattr_get_fd(target.fd, ns.value, name, data, size)
      in String, Path
        follow ? LibExtAttr.extattr_get_file(target.to_s, ns.value, name, data, size) : LibExtAttr.extattr_get_link(target.to_s, ns.value, name, data, size)
      end.to_i64
    end

    private def self.call_set(target : Target, ns : Namespace, name : String, follow : Bool, data : UInt8*, size : Int) : Int64
      check_no_nul!(target, name)
      case target
      in IO::FileDescriptor then LibExtAttr.extattr_set_fd(target.fd, ns.value, name, data, size)
      in String, Path
        follow ? LibExtAttr.extattr_set_file(target.to_s, ns.value, name, data, size) : LibExtAttr.extattr_set_link(target.to_s, ns.value, name, data, size)
      end.to_i64
    end

    private def self.call_delete(target : Target, ns : Namespace, name : String, follow : Bool) : Int32
      check_no_nul!(target, name)
      case target
      in IO::FileDescriptor then LibExtAttr.extattr_delete_fd(target.fd, ns.value, name)
      in String, Path
        follow ? LibExtAttr.extattr_delete_file(target.to_s, ns.value, name) : LibExtAttr.extattr_delete_link(target.to_s, ns.value, name)
      end.to_i32
    end

    private def self.call_list(target : Target, ns : Namespace, follow : Bool, data : UInt8*, size : Int) : Int64
      check_no_nul!(target)
      case target
      in IO::FileDescriptor then LibExtAttr.extattr_list_fd(target.fd, ns.value, data, size)
      in String, Path
        follow ? LibExtAttr.extattr_list_file(target.to_s, ns.value, data, size) : LibExtAttr.extattr_list_link(target.to_s, ns.value, data, size)
      end.to_i64
    end
  {% end %}
end
