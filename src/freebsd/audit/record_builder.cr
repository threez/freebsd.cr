require "socket"

module FreeBSD::Audit
  # Shared convenience overloads for record-building objects.
  #
  # Included by both `FreeBSD::Audit::Record` and
  # `FreeBSD::Casper::AuditHelper::TokenBuffer`. Concrete classes implement the
  # primitive `text(String)`, `address(String)`, and `return_failure(UInt32)`
  # methods; this module adds the ergonomic overloads on top.
  module AuditRecordBuilder
    # Append a text token built from key=value pairs.
    #
    # ```
    # r.text(user: "admin", method: "POST", path: "/login")
    # # writes token: "user=admin method=POST path=/login"
    # ```
    #
    # Values that are empty or contain whitespace, `=`, `"`, `\` or control
    # characters are written as a quoted string (`"` and `\` backslash
    # escaped, control characters as `\xNN`), so a value can never add or
    # shadow a `key=value` pair. A key that is not an identifier, or any
    # NUL byte, raises `InvalidArgumentError`.
    def text(**fields) : Nil
      text(fields.map { |k, v| "#{AuditRecordBuilder.key(k.to_s)}=#{AuditRecordBuilder.quote(v.to_s)}" }.join(' '))
    end

    # :nodoc:
    def self.key(key : String) : String
      unless key.matches?(/\A[A-Za-z_][A-Za-z0-9_.-]*\z/)
        raise InvalidArgumentError.new("invalid audit text key #{key.inspect}")
      end
      key
    end

    # :nodoc:
    # Quote *value* when it could be mistaken for more than one field.
    def self.quote(value : String) : String
      raise InvalidArgumentError.new("audit text must not contain NUL") if value.includes?('\0')
      return value unless value.empty? || value.each_char.any? { |char| char.whitespace? || char.ascii_control? || char == '=' || char == '"' || char == '\\' }
      String.build do |io|
        io << '"'
        value.each_char do |char|
          case char
          when '"', '\\' then io << '\\' << char
          else
            if char.ascii_control? || char.whitespace? && char != ' '
              io << "\\x" << char.ord.to_s(16).rjust(2, '0')
            else
              io << char
            end
          end
        end
        io << '"'
      end
    end

    # Append a remote-address token for a structured socket address.
    # The port component is ignored; only the IP is recorded.
    #
    # ```
    # r.address(Socket::IPAddress.new("192.168.1.1", 443))
    # ```
    def address(addr : Socket::IPAddress) : Nil
      address(addr.address)
    end

    # Append a failure return token for a well-typed `Errno` constant.
    #
    # ```
    # r.return_failure(Errno::EACCES)
    # ```
    def return_failure(error : Errno) : Nil
      return_failure(error.value.to_u32)
    end

    # Append an OCSF activity_id text token.
    # Format: `activity_id=N activity=Name`
    #
    # Called automatically by `Event.write_activity` — rarely needed directly.
    def activity_id(id : UInt8, name : String) : Nil
      text("activity_id=#{id} activity=#{AuditRecordBuilder.quote(name)}")
    end

    # Append an OCSF activity_id token from a typed Activity enum value.
    # *activity* must respond to `#value : UInt8` and `#to_s` — all generated
    # `Activity` enums satisfy this interface.
    #
    # ```
    # r.activity_id(FreeBSD::Audit::Authentication::Activity::Logon)
    # # equivalent to: r.activity_id(1_u8, "Logon")
    # ```
    def activity_id(activity : T) : Nil forall T
      activity_id(activity.value, activity.to_s)
    end
  end
end
