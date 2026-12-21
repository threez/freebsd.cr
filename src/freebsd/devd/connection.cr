require "socket"

module FreeBSD::Devd
  # devd's client sockets: one message per event (SOCK_SEQPACKET), and the
  # older newline-separated stream.
  SEQPACKET_PIPE = "/var/run/devd.seqpacket.pipe"
  STREAM_PIPE    = "/var/run/devd.pipe"

  # A connection to devd's client socket. devd sends every event to every
  # client; reading blocks only the calling fiber.
  #
  # ```
  # devd = FreeBSD::Devd.open
  # devd.each(system: "IFNET") { |event| p event }
  # ```
  class Connection
    getter path : String
    @socket : UNIXSocket
    @pending = [] of String
    @partial = ""
    @buffer = Bytes.new(65536)

    # Connects to `path`, or to the seqpacket socket when it exists and the
    # stream socket otherwise. Raises `NotRunningError` when devd is not
    # running.
    def initialize(path : String | Path? = nil)
      {% unless flag?(:freebsd) %}
        raise UnsupportedPlatformError.new
      {% end %}
      @path = path.try(&.to_s) || (File.exists?(SEQPACKET_PIPE) ? SEQPACKET_PIPE : STREAM_PIPE)
      @socket = Connection.connect(@path)
      @socket.read_buffering = false
    end

    # :nodoc:
    # Tries SOCK_SEQPACKET, then SOCK_STREAM (the socket type must match).
    def self.connect(path : String) : UNIXSocket
      error = nil
      {Socket::Type::SEQPACKET, Socket::Type::STREAM}.each do |type|
        return UNIXSocket.new(path, type)
      rescue ex : Socket::ConnectError | Socket::Error
        error = ex
        # A missing socket or no listener: no point trying the other type.
        break if ex.os_error.in?(Errno::ENOENT, Errno::ECONNREFUSED)
      end
      errno = error.try(&.os_error).as?(Errno)
      raise NotRunningError.new("devd is not running (cannot connect to #{path}: #{error.try(&.message)})", errno)
    end

    # The next event, waiting for it; nil once devd closed the connection
    # (devd stopped). Lines that are not events are skipped.
    def receive : Event?
      while line = next_line
        begin
          return Event.parse(line)
        rescue ParseError
          next
        end
      end
    end

    # The next event, or nil when none arrives within `timeout` (or the
    # connection closed).
    def receive(timeout : Time::Span) : Event?
      @socket.read_timeout = timeout
      receive
    rescue IO::TimeoutError
      nil
    ensure
      @socket.read_timeout = nil unless @socket.closed?
    end

    # The next event matching the filters (see `Event#matches?`), or nil
    # when none arrives within `timeout` (or the connection closed).
    def wait_for(system : String | Regex? = nil, subsystem : String | Regex? = nil, type : String | Regex? = nil,
                 timeout : Time::Span? = nil) : Event?
      deadline = timeout.try { |span| Time.instant + span }
      loop do
        event = if deadline
                  left = deadline - Time.instant
                  return if left <= Time::Span.zero
                  receive(left)
                else
                  receive
                end
        return unless event
        return event if event.matches?(system, subsystem, type)
      end
    end

    # Yields every event matching the filters until the connection closes
    # (or the block breaks).
    def each(system : String | Regex? = nil, subsystem : String | Regex? = nil, type : String | Regex? = nil, & : Event ->) : Nil
      while event = receive
        yield event if event.matches?(system, subsystem, type)
      end
    end

    # Spawns a fiber that sends the matching events to the returned channel
    # and closes it when the connection closes (`#close` ends it).
    def channel(system : String | Regex? = nil, subsystem : String | Regex? = nil, type : String | Regex? = nil,
                capacity : Int32 = 64) : Channel(Event)
      events = Channel(Event).new(capacity)
      spawn(name: "devd #{@path}") do
        each(system, subsystem, type) { |event| events.send(event) }
      rescue IO::Error
        # closed underneath us
      rescue Channel::ClosedError
      ensure
        events.close
      end
      events
    end

    def close : Nil
      @socket.close unless @socket.closed?
    end

    def closed? : Bool
      @socket.closed?
    end

    # Longest event line accepted (devd's own events are far shorter). A peer
    # that never sends a newline, or sends a longer line, makes `receive` /
    # `each` close the connection and raise `LineTooLongError`.
    MAX_LINE = 64 * 1024

    # Events end with a newline on both sockets. A read may return several
    # (FreeBSD's unix SOCK_SEQPACKET does not keep record boundaries
    # without MSG_EOR), so split at newlines and keep the remainder.
    private def next_line : String?
      loop do
        if line = @pending.shift?
          return line
        end
        count = begin
          @socket.read(@buffer)
        rescue ex : IO::Error
          raise ex if ex.is_a?(IO::TimeoutError)
          return if @socket.closed?
          raise ex
        end
        if count == 0
          rest, @partial = @partial, ""
          return rest.empty? ? nil : rest
        end
        text = @partial + String.new(@buffer[0, count])
        parts = text.split('\n')
        @partial = parts.pop
        if @partial.bytesize > MAX_LINE || parts.any? { |part| part.bytesize > MAX_LINE }
          close
          raise LineTooLongError.new("devd sent a line longer than #{MAX_LINE} bytes without a newline; connection closed")
        end
        parts.each { |part| @pending << part unless part.empty? }
      end
    end
  end

  # Opens a connection to devd (see `Connection.new`).
  def self.open(path : String | Path? = nil) : Connection
    Connection.new(path)
  end

  # Opens a connection, yields every event matching the filters until the
  # block breaks (or devd stops), and closes it.
  def self.listen(system : String | Regex? = nil, subsystem : String | Regex? = nil, type : String | Regex? = nil,
                  path : String | Path? = nil, & : Event ->) : Nil
    connection = open(path)
    begin
      connection.each(system, subsystem, type) { |event| yield event }
    ensure
      connection.close
    end
  end

  # True when devd accepts connections.
  def self.running?(path : String | Path? = nil) : Bool
    open(path).close
    true
  rescue NotRunningError | UnsupportedPlatformError
    false
  end
end
