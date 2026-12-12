module FreeBSD::Jail
  # Kernel type information about one jail parameter, as reported by the
  # `security.jail.param.*` sysctl tree (see `Jail.params`, `Jail.describe`).
  struct ParamInfo
    enum Type
      Int
      UInt
      Long
      ULong
      Int64
      UInt64
      String
      Bool
      JailSys
      IPv4
      IPv6
      # A struct the bindings cannot convert (exported as nothing).
      Opaque
      Node
    end

    # Canonical parameter name, e.g. `"host.hostname"` or `"allow.raw_sockets"`.
    getter name : ::String
    getter type : Type
    # True for list-valued parameters such as `ip4.addr`.
    getter? array : Bool
    # True if the parameter can be given when creating a jail. False for
    # read-only parameters such as `parent`, `dying` or `children.cur`.
    getter? settable : Bool
    # True if the parameter can be changed on a running jail. False for
    # create-only parameters (`path`, `vnet`, `ip4`, `osrelease`, `jid`, …)
    # and read-only ones.
    getter? updatable : Bool
    # Maximum length for strings, element size for arrays, value size otherwise.
    getter size : Int32

    def initialize(@name, @type, @array, @settable, @updatable, @size)
    end

    {% if flag?(:freebsd) %}
      # :nodoc:
      def self.from(jp : LibJail::Jailparam) : ParamInfo
        ctltype = jp.jp_ctltype.to_u32!
        type = case ctltype & LibJail::CTLTYPE
               when LibJail::CTLTYPE_INT
                 if jp.jp_flags & (LibJail::JP_BOOL | LibJail::JP_NOBOOL) != 0
                   Type::Bool
                 elsif jp.jp_flags & LibJail::JP_JAILSYS != 0
                   Type::JailSys
                 else
                   Type::Int
                 end
               when LibJail::CTLTYPE_UINT   then Type::UInt
               when LibJail::CTLTYPE_LONG   then Type::Long
               when LibJail::CTLTYPE_ULONG  then Type::ULong
               when LibJail::CTLTYPE_S64    then Type::Int64
               when LibJail::CTLTYPE_U64    then Type::UInt64
               when LibJail::CTLTYPE_STRING then Type::String
               when LibJail::CTLTYPE_NODE   then Type::Node
               when LibJail::CTLTYPE_STRUCT
                 case jp.jp_structtype
                 when LibJail::JPS_IN_ADDR  then Type::IPv4
                 when LibJail::JPS_IN6_ADDR then Type::IPv6
                 else                            Type::Opaque
                 end
               else Type::Opaque
               end
        array = jp.jp_elemlen > 0 && type != Type::String
        size = array ? jp.jp_elemlen : jp.jp_valuelen
        updatable = ctltype & LibJail::CTLFLAG_WR != 0
        settable = updatable || ctltype & LibJail::CTLFLAG_TUN != 0
        new(::String.new(jp.jp_name), type, array, settable, updatable, size.to_i32)
      end
    {% end %}
  end
end
