module FreeBSD::Audit::Trail
  # One parsed BSM audit record: its header and tokens, with shortcuts to
  # the common ones. Prints like praudit(1), one token per line.
  #
  # ```
  # record.event_name # => "AUE_execve"
  # record.subject.try(&.euid)
  # record.exec_args # => ["/usr/bin/true"]
  # record.success?  # => true
  # ```
  class Record
    getter header : Header
    getter tokens : Array(Token)
    # The raw record, as read.
    getter bytes : Bytes

    def initialize(@header : Header, @tokens : Array(Token), @bytes : Bytes)
    end

    # Decodes one record (header to trailer) from its bytes.
    def self.parse(bytes : Bytes) : Record
      decoder = Decoder.new(bytes)
      header = decoder.token.as?(Header) || raise ParseError.new("a BSM record starts with a header token")
      tokens = [header] of Token
      until decoder.done?
        token = decoder.token
        tokens << token
        break if token.is_a?(Trailer) || (token.is_a?(Opaque) && !token.known?)
      end
      new(header, tokens, bytes)
    end

    def event : UInt16
      @header.event
    end

    def modifier : UInt16
      @header.modifier
    end

    def time : Time
      @header.time
    end

    def event_info : EventInfo?
      FreeBSD::Audit.event_info(event)
    end

    # `AUE_execve`, or the number for events not in audit_event(5).
    def event_name : String
      event_info.try(&.name) || event.to_s
    end

    # `execve(2)`, as praudit(1) shows it.
    def description : String
      event_info.try(&.description) || event.to_s
    end

    # The event's classes (`["ex", "pc"]`).
    def classes : Array(String)
      event_info.try(&.classes) || [] of String
    end

    # The tokens of one kind: `record.all(Trail::PathToken)`.
    def all(type : T.class) : Array(T) forall T
      @tokens.compact_map(&.as?(T))
    end

    def first?(type : T.class) : T? forall T
      @tokens.each { |token| return token if token.is_a?(T) }
      nil
    end

    # Who caused the event (the `subject` token).
    def subject : Subject?
      all(Subject).find { |token| !token.process? }
    end

    # The process acted upon (a `process` token: signals, ptrace, …).
    def process : Subject?
      all(Subject).find(&.process?)
    end

    def return_token : Return?
      first?(Return)
    end

    # True unless the record reports a failure.
    def success? : Bool
      return_token.try(&.success?) != false
    end

    # The failure's error (nil on success).
    def error : Errno?
      return_token.try(&.error)
    end

    def paths : Array(String)
      all(PathToken).map(&.path)
    end

    def texts : Array(String)
      all(Text).map(&.text)
    end

    def arguments : Array(Argument)
      all(Argument)
    end

    # An execve's arguments (nil for other events).
    def exec_args : Array(String)?
      all(ExecStrings).find { |token| !token.environment? }.try(&.strings)
    end

    def exec_env : Array(String)?
      all(ExecStrings).find(&.environment?).try(&.strings)
    end

    def attributes : Array(Attribute)
      all(Attribute)
    end

    def sockets : Array(SocketToken)
      all(SocketToken)
    end

    def addresses : Array(String)
      all(InAddr).map(&.address)
    end

    # The jail the event happened in (nil on the host).
    def jail : String?
      first?(ZoneName).try(&.zone)
    end

    # praudit(1)'s default output: one token per line.
    def to_s(io : IO) : Nil
      @tokens.each_with_index do |token, index|
        io << '\n' unless index.zero?
        io << token
      end
    end

    # praudit -l: the whole record on one line.
    def to_line : String
      @tokens.join(',')
    end

    def inspect(io : IO) : Nil
      io << "#<FreeBSD::Audit::Trail::Record " << event_name << ' ' << time << '>'
    end
  end
end
