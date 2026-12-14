module FreeBSD::MAC
  # The policy modules this binding covers, by name, with their kernel
  # module.
  MODULES = {bsdextended: "mac_bsdextended", portacl: "mac_portacl", do: "mac_do"}

  # True when the policy's module is loaded (or built into the kernel):
  # `:bsdextended`, `:portacl` or `:do`.
  def self.loaded?(policy : Symbol) : Bool
    name = module_name(policy)
    {% if flag?(:freebsd) %}
      Kld.loaded?(name)
    {% else %}
      false
    {% end %}
  end

  # Loads the policy's kernel module (`kldload mac_<policy>`); does
  # nothing when it is loaded already. Needs root on the host.
  def self.load(policy : Symbol) : Nil
    name = module_name(policy)
    return if loaded?(policy)
    {% if flag?(:freebsd) %}
      begin
        Kld.ensure_loaded(name)
      rescue error : Kld::Error
        raise Error.build("kldload", error.message.to_s, error.errno)
      end
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  private def self.module_name(policy : Symbol) : String
    MODULES[policy]? || raise InvalidError.new("mac", "unknown policy #{policy.inspect} (#{MODULES.keys.join(", ")})")
  end

  # :nodoc:
  # Reads an integer sysctl.
  def self.sysctl_int(name : String) : Int64
    sysctl { Sysctl.get_i64(name) }
  end

  # :nodoc:
  def self.sysctl_set_int(name : String, value : Int) : Nil
    sysctl { Sysctl.set(name, value) }
  end

  # :nodoc:
  def self.sysctl_string(name : String) : String
    sysctl { Sysctl.get_string(name) }
  end

  # :nodoc:
  def self.sysctl_set_string(name : String, value : String) : Nil
    sysctl { Sysctl.set(name, value) }
  end

  # Runs a `FreeBSD::Sysctl` call and raises its failures as MAC errors,
  # pointing at the policy module when the OID is missing.
  private def self.sysctl(&)
    {% if flag?(:freebsd) %}
      yield
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  rescue error : Sysctl::Error
    text = error.message.to_s
    text += " (is the policy module loaded?)" if error.is_a?(Sysctl::NotFoundError)
    raise case error
    when Sysctl::NotFoundError   then NotFoundError.new("sysctl", text, error.errno)
    when Sysctl::PermissionError then PermissionError.new("sysctl", text, error.errno)
    when Sysctl::InvalidError    then InvalidError.new("sysctl", text, error.errno)
    else                              SystemError.new("sysctl", text, error.errno)
    end
  end
end
