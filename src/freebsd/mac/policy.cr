module FreeBSD::MAC
  # The policy modules this binding covers, by name, with their kernel
  # module.
  MODULES = {bsdextended: "mac_bsdextended", portacl: "mac_portacl", do: "mac_do"}

  # True when the policy's module is loaded (or built into the kernel):
  # `:bsdextended`, `:portacl` or `:do`.
  def self.loaded?(policy : Symbol) : Bool
    module_name(policy)
    sysctl_exists?("security.mac.#{policy}.enabled")
  end

  # Loads the policy's kernel module (`kldload mac_<policy>`); does
  # nothing when it is loaded already. Needs root on the host.
  def self.load(policy : Symbol) : Nil
    name = module_name(policy)
    return if loaded?(policy)
    {% if flag?(:freebsd) %}
      # By file name: a bare name is looked up as a module in
      # linker.hints, where MAC policies have no entry (ENOENT).
      if LibMAC.kldload("#{name}.ko") != 0
        errno = Errno.value
        raise Error.build("kldload", "kldload #{name}: #{errno.message}", errno) unless errno.eexist?
      end
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  private def self.module_name(policy : Symbol) : String
    MODULES[policy]? || raise InvalidError.new("mac", "unknown policy #{policy.inspect} (#{MODULES.keys.join(", ")})")
  end

  # :nodoc:
  def self.sysctl_exists?(name : String) : Bool
    {% if flag?(:freebsd) %}
      size = LibC::SizeT.new(0)
      LibC.sysctlbyname(name, nil, pointerof(size), nil, 0) == 0
    {% else %}
      false
    {% end %}
  end

  # :nodoc:
  # Reads an integer sysctl (int or u_int).
  def self.sysctl_int(name : String) : Int64
    {% if flag?(:freebsd) %}
      value = 0_i64
      size = LibC::SizeT.new(sizeof(Int64))
      check("sysctl", name, LibC.sysctlbyname(name, pointerof(value).as(Void*), pointerof(size), nil, 0))
      size == 4 ? pointerof(value).as(Int32*).value.to_i64 : value
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # :nodoc:
  def self.sysctl_set_int(name : String, value : Int) : Nil
    {% if flag?(:freebsd) %}
      int = value.to_i32
      check("sysctl", "#{name}=#{value}", LibC.sysctlbyname(name, nil, nil, pointerof(int).as(Void*), sizeof(Int32)))
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # :nodoc:
  def self.sysctl_string(name : String) : String
    {% if flag?(:freebsd) %}
      loop do
        size = LibC::SizeT.new(0)
        check("sysctl", name, LibC.sysctlbyname(name, nil, pointerof(size), nil, 0))
        buffer = Bytes.new(size + 1)
        size = LibC::SizeT.new(buffer.size)
        if LibC.sysctlbyname(name, buffer.to_unsafe.as(Void*), pointerof(size), nil, 0) != 0
          next if Errno.value.enomem? # grew in between
          check("sysctl", name, -1)
        end
        return String.new(buffer.to_unsafe)
      end
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # :nodoc:
  def self.sysctl_set_string(name : String, value : String) : Nil
    {% if flag?(:freebsd) %}
      check("sysctl", "#{name}=#{value.inspect}", LibC.sysctlbyname(name, nil, nil, value.to_unsafe.as(Void*), value.bytesize + 1))
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  private def self.check(op : String, subject : String, result : Int32) : Nil
    return if result == 0
    errno = Errno.value
    hint = errno.enoent? ? " (is the policy module loaded?)" : ""
    raise Error.build(op, "#{op} #{subject}: #{errno.message}#{hint}", errno)
  end
end
