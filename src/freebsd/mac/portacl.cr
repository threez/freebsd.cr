require "system/user"
require "system/group"

module FreeBSD::MAC
  # mac_portacl(4): which users and groups may bind which low TCP and UDP
  # ports (up to `port_high`, 1023 by default), through the
  # `security.mac.portacl.*` sysctls.
  #
  # ```
  # FreeBSD::MAC::PortACL.rules = FreeBSD::MAC::PortACL.build do
  #   allow user: "www", tcp: [80, 443]
  #   allow group: 53, udp: 53, tcp: 53
  # end
  # FreeBSD::MAC::PortACL.rules.map(&.to_s) # => ["uid:80:tcp:80", "uid:80:tcp:443", …]
  # ```
  #
  # The ports must also be outside `net.inet.ip.portrange.reservedlow` /
  # `reservedhigh` (set reservedhigh to 0), or the kernel's own privilege
  # check refuses them first.
  module PortACL
    RULES_SYSCTL = "security.mac.portacl.rules"

    enum IdType
      Uid
      Gid
    end

    enum Protocol
      Tcp
      Udp
    end

    # `idtype:id:protocol:port`, e.g. `uid:80:tcp:80`.
    record Rule, id_type : IdType, id : UInt32, protocol : Protocol, port : UInt16 do
      def self.parse(rule : Rule) : Rule
        rule
      end

      def self.parse(text : String) : Rule
        parts = text.strip.split(':')
        fail(text, "expected idtype:id:protocol:port") unless parts.size == 4
        id_type = IdType.parse?(parts[0]) || fail(text, "idtype must be uid or gid")
        id = parts[1].to_u32? || fail(text, "the id must be a number (names are not allowed)")
        protocol = Protocol.parse?(parts[2]) || fail(text, "protocol must be tcp or udp")
        port = parts[3].to_u16? || fail(text, "invalid port #{parts[3].inspect}")
        new(id_type, id, protocol, port)
      end

      private def self.fail(text : String, message : String) : NoReturn
        raise InvalidError.new("portacl", "invalid portacl rule #{text.inspect}: #{message}")
      end

      def to_s(io : IO) : Nil
        io << id_type.to_s.downcase << ':' << id << ':' << protocol.to_s.downcase << ':' << port
      end
    end

    # The DSL of `PortACL.build`.
    class Builder
      getter rules = [] of Rule

      # Allows a user (`user:`, a uid or name) or group (`group:`) to bind
      # the given TCP and UDP ports.
      def allow(*, user : Int | String? = nil, group : Int | String? = nil,
                tcp : Int | Enumerable(Int) = [] of Int32, udp : Int | Enumerable(Int) = [] of Int32) : Nil
        id_type, id = if user && group.nil?
                        {IdType::Uid, PortACL.uid(user)}
                      elsif group && user.nil?
                        {IdType::Gid, PortACL.gid(group)}
                      else
                        raise InvalidError.new("portacl", "allow needs exactly one of user: and group:")
                      end
        {Protocol::Tcp => tcp, Protocol::Udp => udp}.each do |protocol, ports|
          (ports.is_a?(Int) ? [ports] : ports).each do |port|
            raise InvalidError.new("portacl", "invalid port #{port}") unless 0 <= port <= 65535
            @rules << Rule.new(id_type, id, protocol, port.to_u16)
          end
        end
      end
    end

    def self.build(&) : Array(Rule)
      builder = Builder.new
      with builder yield builder
      builder.rules
    end

    # Parses the rules sysctl's format: rules separated by commas.
    def self.parse(text : String) : Array(Rule)
      text.split(',').map(&.strip).reject(&.empty?).map { |rule| Rule.parse(rule) }
    end

    def self.format(rules : Enumerable(Rule | String)) : String
      rules.map { |rule| Rule.parse(rule).to_s }.join(',')
    end

    # The rules in the kernel (`security.mac.portacl.rules`).
    def self.rules : Array(Rule)
      parse(MAC.sysctl_string(RULES_SYSCTL))
    end

    # Replaces the rules.
    def self.rules=(rules : Enumerable(Rule | String) | String) : Nil
      text = rules.is_a?(String) ? format(parse(rules)) : format(rules)
      MAC.sysctl_set_string(RULES_SYSCTL, text)
    end

    # Adds a rule unless it is there already.
    def self.add(rule : Rule | String) : Nil
      rule = Rule.parse(rule)
      current = rules
      self.rules = current + [rule] unless current.includes?(rule)
    end

    def self.delete(rule : Rule | String) : Nil
      rule = Rule.parse(rule)
      self.rules = rules.reject(rule)
    end

    def self.clear : Nil
      MAC.sysctl_set_string(RULES_SYSCTL, "")
    end

    def self.enabled? : Bool
      MAC.sysctl_int("security.mac.portacl.enabled") != 0
    end

    def self.enabled=(value : Bool) : Bool
      MAC.sysctl_set_int("security.mac.portacl.enabled", value ? 1 : 0)
      value
    end

    # The highest port the rules control (`port_high`, 1023 by default).
    def self.port_high : Int32
      MAC.sysctl_int("security.mac.portacl.port_high").to_i32
    end

    def self.port_high=(value : Int) : Int
      raise InvalidError.new("portacl", "invalid port #{value}") unless 0 <= value <= 65535
      MAC.sysctl_set_int("security.mac.portacl.port_high", value)
      value
    end

    # Root may bind every controlled port (`suser_exempt`).
    def self.superuser_exempt? : Bool
      MAC.sysctl_int("security.mac.portacl.suser_exempt") != 0
    end

    def self.superuser_exempt=(value : Bool) : Bool
      MAC.sysctl_set_int("security.mac.portacl.suser_exempt", value ? 1 : 0)
      value
    end

    # Binding port 0 (a port the kernel picks) is always allowed
    # (`autoport_exempt`).
    def self.autoport_exempt? : Bool
      MAC.sysctl_int("security.mac.portacl.autoport_exempt") != 0
    end

    def self.autoport_exempt=(value : Bool) : Bool
      MAC.sysctl_set_int("security.mac.portacl.autoport_exempt", value ? 1 : 0)
      value
    end

    # :nodoc:
    def self.uid(user : Int | String) : UInt32
      return check_id(user) if user.is_a?(Int)
      user.to_u32? || System::User.find_by?(name: user).try(&.id.to_u32) ||
        raise InvalidError.new("portacl", "unknown user #{user.inspect}")
    end

    # :nodoc:
    def self.gid(group : Int | String) : UInt32
      return check_id(group) if group.is_a?(Int)
      group.to_u32? || System::Group.find_by?(name: group).try(&.id.to_u32) ||
        raise InvalidError.new("portacl", "unknown group #{group.inspect}")
    end

    private def self.check_id(id : Int) : UInt32
      raise InvalidError.new("portacl", "invalid id #{id}") unless 0 <= id <= UInt32::MAX
      id.to_u32
    end
  end
end
