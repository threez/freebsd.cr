require "./api"

module FreeBSD::Services::Console
  # What the service may do: how many consoles, how much history, how much a
  # client may type at once, and the prompts `login` looks for. The default
  # allows nothing (no consoles).
  class Policy
    getter history : Int32
    getter max_consoles : Int32
    getter max_type : Int32
    getter name : Regex
    getter login_prompt : Regex
    getter password_prompt : Regex
    getter login_timeout : Time::Span

    # *history*: ring buffer size in bytes. *max_consoles*: captures at once
    # (0: none). *max_type*: bytes of one `type`/`login` field. *name*: the
    # pattern console names must match entirely.
    def initialize(@history : Int32 = 64 * 1024, @max_consoles : Int32 = 0, @max_type : Int32 = 256,
                   @name : Regex = /[A-Za-z0-9][A-Za-z0-9._-]{0,63}/,
                   @login_prompt : Regex = /login:\s*\z/, @password_prompt : Regex = /[Pp]assword:\s*\z/,
                   @login_timeout : Time::Span = 10.seconds)
      raise ArgumentError.new("history must be 1..64 MiB") unless 1 <= @history <= 64 * 1024 * 1024
      raise ArgumentError.new("negative max_consoles") if @max_consoles < 0
      raise ArgumentError.new("max_type must be 1..65536") unless 1 <= @max_type <= 65536
    end

    # *value* as a console name.
    def name!(value : String) : String
      match = @name.match(value)
      if value.empty? || match.nil? || match.begin != 0 || match.end != value.size
        raise Api::Refused.new(text: "invalid console name")
      end
      value
    end

    # *text* as typed input: within `max_type` bytes.
    def typed!(text : String) : String
      raise Api::Refused.new(text: "text is longer than #{@max_type} bytes") if text.bytesize > @max_type
      text
    end
  end
end
