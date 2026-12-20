module FreeBSD::Kenv
  # Which kernel environment to dump: the live one (`Dynamic`, what
  # kenv(1) prints), the one the boot loader handed over (`Loader`) or
  # the one compiled into the kernel config (`Static`). The last two
  # are destroyed after boot by default (`NotFoundError`, as on this
  # host's kenv(1) `-l`).
  enum Source
    Dynamic
    Loader
    Static
  end

  MAX_NAME_LENGTH  = 128
  MAX_VALUE_LENGTH = 128

  # Value of *name*, or nil when it is not set.
  def self.get?(name : String) : String?
    get(name)
  rescue NotFoundError
    nil
  end

  # Value of *name*; `NotFoundError` when it is not set.
  def self.get(name : String) : String
    check_name!("get", name)
    {% if flag?(:freebsd) %}
      buffer = Bytes.new(MAX_VALUE_LENGTH + 1)
      length = LibKenv.kenv(LibKenv::KENV_GET, name, buffer.to_unsafe.as(LibC::Char*), buffer.size)
      raise Error.from_errno("get", name) if length < 0
      String.new(buffer.to_unsafe.as(UInt8*))
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # :ditto:
  def self.[](name : String) : String
    get(name)
  end

  # :ditto:
  def self.[]?(name : String) : String?
    get?(name)
  end

  # True when *name* is set.
  def self.has?(name : String) : Bool
    !get?(name).nil?
  end

  # Sets *name* to *value* (root on the host). The change is only in the
  # running kernel: persist it in /boot/loader.conf (see `LoaderConf`).
  def self.set(name : String, value : String) : Nil
    check_name!("set", name)
    if value.bytesize > MAX_VALUE_LENGTH
      raise InvalidError.new("set", "kenv set #{name}: value longer than #{MAX_VALUE_LENGTH} bytes")
    end
    raise InvalidError.new("set", "kenv set #{name}: value contains NUL") if value.includes?('\0')
    {% if flag?(:freebsd) %}
      # len counts the terminating NUL.
      if LibKenv.kenv(LibKenv::KENV_SET, name, value, value.bytesize + 1) != 0
        raise Error.from_errno("set", name)
      end
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # Removes *name* (root on the host); `NotFoundError` when it is not set.
  def self.unset(name : String) : Nil
    check_name!("unset", name)
    {% if flag?(:freebsd) %}
      if LibKenv.kenv(LibKenv::KENV_UNSET, name, Pointer(LibC::Char).null, 0) != 0
        raise Error.from_errno("unset", name)
      end
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # The whole environment as a name to value hash (what `kenv` prints).
  def self.all(source : Source = Source::Dynamic) : Hash(String, String)
    dump(source)
  end

  # Dumps an environment. The kernel's `KENV_DUMP*` actions return the
  # size needed for a null buffer and then fill it, so this retries when
  # the environment grew in between. A source that was destroyed after
  # boot (`Loader`, `Static`) raises `NotFoundError`.
  def self.dump(source : Source = Source::Dynamic) : Hash(String, String)
    {% if flag?(:freebsd) %}
      action = case source
               in .dynamic? then LibKenv::KENV_DUMP
               in .loader?  then LibKenv::KENV_DUMP_LOADER
               in .static?  then LibKenv::KENV_DUMP_STATIC
               end
      loop do
        size = LibKenv.kenv(action, Pointer(LibC::Char).null, Pointer(LibC::Char).null, 0)
        raise Error.from_errno("dump", source.to_s.downcase) if size < 0
        capacity = size + 4096 # slack for variables added meanwhile
        buffer = Bytes.new(capacity)
        length = LibKenv.kenv(action, Pointer(LibC::Char).null, buffer.to_unsafe.as(LibC::Char*), capacity)
        raise Error.from_errno("dump", source.to_s.downcase) if length < 0
        # Quirk (15.2): filling a buffer returns 0, not the byte count the
        # man page promises, so scan the zero-filled buffer instead. A
        # non-NUL last byte means it was cut short: retry bigger.
        next if buffer[capacity - 1] != 0
        return parse_dump(buffer)
      end
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # Parses the `name=value\0name=value\0…` dump format. Entries without
  # an `=` are skipped (the kernel drops them as well).
  def self.parse_dump(bytes : Bytes) : Hash(String, String)
    result = {} of String => String
    start = 0
    bytes.each_with_index do |byte, index|
      next unless byte == 0
      if index > start
        entry = String.new(bytes[start, index - start])
        if split = entry.index('=')
          result[entry[0, split]] = entry[(split + 1)..]
        end
      end
      start = index + 1
    end
    result
  end

  private def self.check_name!(op : String, name : String) : Nil
    if name.empty? || name.includes?('\0') || name.includes?('=')
      raise InvalidError.new(op, "kenv #{op}: invalid variable name #{name.inspect}")
    end
    if name.bytesize > MAX_NAME_LENGTH
      raise InvalidError.new(op, "kenv #{op}: name longer than #{MAX_NAME_LENGTH} bytes")
    end
  end
end
