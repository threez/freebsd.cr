require "socket"

module FreeBSD::Jail
  # Convenience value type for building a heterogeneous parameter hash, e.g.
  # `{"name" => "web", "persist" => true} of String => Jail::Value`. Any
  # `Hash`/`NamedTuple` whose values `param_value` accepts works as well.
  alias Value = String | Bool | Int32 | Int64 | UInt32 | UInt64 | Sys | Symbol |
                Socket::IPAddress | Array(String) | Array(Socket::IPAddress)?

  # Converts a Crystal value to the string form libjail's `jailparam_import`
  # understands. `nil` means "no value": for a bool it sets it (bare name),
  # for a `key=value` sub-parameter (`meta.x`) it removes the key.
  def self.param_value(value : Nil) : String?
    nil
  end

  # :ditto:
  def self.param_value(value : String) : String?
    value
  end

  # :ditto:
  def self.param_value(value : Bool) : String?
    value ? "true" : "false"
  end

  # :ditto:
  def self.param_value(value : Sys) : String?
    value.to_s.downcase
  end

  # :ditto:
  def self.param_value(value : Symbol | Int) : String?
    value.to_s
  end

  # :ditto:
  def self.param_value(value : Socket::IPAddress) : String?
    value.address
  end

  # Lists (e.g. `ip4.addr`) are imported as comma-separated strings; an
  # empty list clears the parameter.
  def self.param_value(value : Enumerable) : String?
    value.compact_map { |element| param_value(element) }.join(',')
  end

  # :nodoc:
  def self.normalize(params : Hash | NamedTuple) : Array({String, String?})
    params.map { |key, value| {key.to_s, param_value(value).as(String?)} }
  end

  {% if flag?(:freebsd) %}
    # :nodoc:
    def self.last_errmsg : String?
      buf = LibJail.jail_errmsg
      msg = String.new(buf.to_unsafe)
      msg.empty? ? nil : msg
    end

    # :nodoc:
    #
    # An owned array of libjail `struct jailparam`. libjail stores malloc'd
    # name/value pointers in each entry, so the list must be released with
    # `#free` (use `ParamList.open`).
    class ParamList
      def self.open(&)
        list = new
        begin
          yield list
        ensure
          list.free
        end
      end

      def initialize
        @params = [] of LibJail::Jailparam
      end

      def size : Int32
        @params.size
      end

      # Appends parameter `name`, resolving its kernel type. Returns its index.
      def add(name : String) : Int32
        jp = LibJail::Jailparam.new
        LibJail.jailparam_init(pointerof(jp), name)
        if jp.jp_name.null?
          errno = Errno.value
          raise UnknownParamError.new(name, Jail.last_errmsg || "unknown parameter: #{name}") if errno.enoent?
          raise Error.from_libjail("jailparam_init", errno)
        end
        @params << jp
        @params.size - 1
      end

      # Appends `name` with `value` (see `Jail.param_value`).
      def add(name : String, value : String?) : Int32
        index = add(name)
        import(index, value)
        index
      end

      def import(index : Int32, value : String?) : Nil
        return if value.nil?
        if LibJail.jailparam_import(entry(index), value) != 0
          raise Error.from_libjail("jailparam_import", Errno.value)
        end
      end

      def info(index : Int32) : ParamInfo
        ParamInfo.from(@params[index])
      end

      def name(index : Int32) : String
        String.new(@params[index].jp_name)
      end

      # The current value as a string (lists are comma-separated), or nil when
      # the parameter has no value or cannot be represented as a string.
      def export(index : Int32) : String?
        ptr = LibJail.jailparam_export(entry(index))
        return nil if ptr.null?
        begin
          String.new(ptr)
        ensure
          LibC.free(ptr.as(Void*))
        end
      end

      # The raw int value of an int parameter (e.g. a returned `desc`).
      def int_value(index : Int32) : Int32
        value = entry(index).value.jp_value
        raise Error.new("jailparam", "parameter #{name(index)} has no value") if value.null?
        value.as(Int32*).value
      end

      # `jailparam_set`: returns the jid.
      def set(flags : Flags) : Int32
        jid = LibJail.jailparam_set(@params.to_unsafe, @params.size.to_u32, flags.value)
        raise Error.from_libjail("jail_set", Errno.value) if jid < 0
        jid
      end

      # `jailparam_get`: returns the jid, or nil if no matching jail exists.
      def get(flags : Flags) : Int32?
        jid = LibJail.jailparam_get(@params.to_unsafe, @params.size.to_u32, flags.value)
        if jid < 0
          errno = Errno.value
          return nil if errno.enoent?
          raise Error.from_libjail("jail_get", errno)
        end
        jid
      end

      def free : Nil
        LibJail.jailparam_free(@params.to_unsafe, @params.size.to_u32)
        @params.clear
      end

      private def entry(index : Int32) : LibJail::Jailparam*
        raise IndexError.new unless 0 <= index < @params.size
        @params.to_unsafe + index
      end
    end
  {% else %}
    # :nodoc:
    class ParamList
      def self.open(&) : NoReturn
        raise UnsupportedPlatformError.new
      end
    end
  {% end %}
end
