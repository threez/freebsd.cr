require "./api"
require "./policy"
require "./ring"

module FreeBSD::Services::Console
  # The console service. One `Capture` per attached console: a reader fiber
  # moves what the guest prints into the ring, the log and the `output` event.
  # `on_edge_closed` stops every capture (a restarted client attaches again).
  # Runs in capability mode: it only uses descriptors it was handed.
  #
  # ```
  # server = FreeBSD::Services::Console::Server.new(FreeBSD::Services::Console::Policy.new(max_consoles: 64))
  # ```
  class Server < Api::Handler
    # :nodoc:
    class Capture
      getter name : String
      getter ring : Ring
      property? stopped = false
      property? closed = false
      getter login_lock = Mutex.new
      getter signal = Channel(Nil).new(1)
      @device : IO::FileDescriptor?
      @log : IO::FileDescriptor?

      def initialize(@name : String, @device : IO::FileDescriptor, @log : IO::FileDescriptor, capacity : Int32)
        @ring = Ring.new(capacity)
      end

      def device : IO::FileDescriptor
        @device || raise Api::NotAttached.new(text: "the console is not attached")
      end

      def log(data : Bytes) : Nil
        @log.try &.write(data)
      rescue IO::Error
        @log.try { |io| io.close rescue nil }
        @log = nil # a broken log must not stop the capture
      end

      def notify : Nil
        select
        when @signal.send(nil)
        else
        end
      end

      # Stops reading and releases both descriptors.
      def stop : Nil
        @stopped = true
        @device.try { |io| io.close rescue nil }
        @log.try { |io| io.close rescue nil }
        @device = nil
        @log = nil
        notify
      end
    end

    getter policy : Policy

    def initialize(@policy : Policy = Policy.new)
      @captures = {} of String => Capture
      @lock = Mutex.new
    end

    def attach(name : String, device : IO::FileDescriptor, log : IO::FileDescriptor) : Nil
      name = @policy.name!(name)
      # privsep closes the received descriptors when this call returns: keep copies
      own_device = IO::FileDescriptor.new(::FreeBSD::Privsep.keep_fd(device.fd), blocking: false)
      own_log = IO::FileDescriptor.new(::FreeBSD::Privsep.keep_fd(log.fd), blocking: true)
      own_device.sync = true
      own_log.sync = true
      capture = Capture.new(name, own_device, own_log, @policy.history)
      old = @lock.synchronize do
        unless @captures.has_key?(name) || @captures.size < @policy.max_consoles
          own_device.close
          own_log.close
          raise Api::Refused.new(text: "too many consoles (limit #{@policy.max_consoles})")
        end
        @captures.put(name, capture) { nil }
      end
      old.try &.stop
      spawn(name: "console #{name}") { read_loop(capture) }
      nil
    end

    def stop(name : String) : Nil
      capture(name).stop
      nil
    end

    def forget(name : String) : Nil
      name = @policy.name!(name)
      old = @lock.synchronize { @captures.delete(name) }
      old.try &.stop
      nil
    end

    def type(name : String, text : String) : Nil
      capture = live(name)
      write(capture, @policy.typed!(text).to_slice)
    end

    def login(name : String, user : String, password : String) : Nil
      capture = live(name)
      @policy.typed!(user)
      @policy.typed!(password)
      raise Api::Refused.new(text: "user must not be empty") if user.empty?
      capture.login_lock.synchronize do
        tail = Stripper.strip(capture.ring.tail(128))
        unless @policy.login_prompt.matches?(tail)
          raise Api::Refused.new(text: "no login prompt: already logged in? press Enter first")
        end
        mark = capture.ring.total
        write(capture, "#{user}\r".to_slice)
        wait_for(capture, @policy.password_prompt, mark, @policy.login_timeout)
        write(capture, "#{password}\r".to_slice)
      end
    end

    def history(name : String) : Bytes
      capture(name).ring.to_slice
    end

    def text(name : String, max_chars : Int32) : String
      raise Api::Refused.new(text: "max_chars must be positive") unless max_chars > 0
      stripped = Stripper.strip(capture(name).ring.to_slice, normalize: true).rstrip
      stripped.size > max_chars ? stripped[stripped.size - max_chars..] : stripped
    end

    protected def on_edge_closed(edge : ::FreeBSD::Privsep::Edge) : Nil
      all = @lock.synchronize { @captures.values }
      all.each(&.stop)
    end

    private def capture(name : String) : Capture
      name = @policy.name!(name)
      @lock.synchronize { @captures[name]? } || raise Api::NotAttached.new(text: "no console attached under that name")
    end

    private def live(name : String) : Capture
      capture = capture(name)
      raise Api::NotAttached.new(text: "the console is stopped or closed") if capture.stopped? || capture.closed?
      capture
    end

    private def write(capture : Capture, data : Bytes) : Nil
      device = capture.device
      device.write(data)
      device.flush
    rescue IO::Error
      raise Api::NotAttached.new(text: "the console is closed")
    end

    # Waits until what came in after *mark* matches *pattern*; the reader
    # fiber signals on every chunk.
    private def wait_for(capture : Capture, pattern : Regex, mark : Int64, timeout : Time::Span) : Nil
      deadline = Time.instant + timeout
      loop do
        return if pattern.matches?(Stripper.strip(capture.ring.since(mark)))
        raise Api::Refused.new(text: "the console closed") if capture.closed? || capture.stopped?
        left = deadline - Time.instant
        raise Api::Refused.new(text: "no password prompt after #{timeout.total_seconds.to_i}s") if left <= Time::Span.zero
        select
        when capture.signal.receive
        when timeout(left)
        end
      end
    end

    private def read_loop(capture : Capture) : Nil
      buffer = Bytes.new(4096)
      device = capture.device
      loop do
        count = device.read(buffer)
        break if count == 0
        data = buffer[0, count].dup
        capture.ring.write(data)
        capture.log(data)
        capture.notify
        emit_output(capture.name, data)
      end
    rescue IO::Error
    ensure
      finish(capture)
    end

    # The guest end went away (or the capture was stopped).
    private def finish(capture : Capture) : Nil
      was_stopped = capture.stopped?
      capture.closed = true
      capture.notify
      return if was_stopped
      current = @lock.synchronize { @captures[capture.name]? }
      emit_closed(capture.name) if current.same?(capture)
    end
  end
end
