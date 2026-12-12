require "./errors"

module FreeBSD::Privsep
  # :nodoc:
  # Monotonic clock as a `Time::Span`, independent of the `Time.monotonic` →
  # `Time.instant` rename across supported Crystal versions.
  def self.monotonic : Time::Span
    seconds, nanoseconds = Crystal::System::Time.monotonic
    Time::Span.new(seconds: seconds, nanoseconds: nanoseconds)
  end

  # Raised internally when a peer exhausts a declared budget (rate limit,
  # error budget, in-flight). Converted into a `TrapKind::Budget` trap.
  class BudgetError < ProtocolError
  end

  # Per-edge limits. Both ends of an edge are configured with the same
  # `Limits` (taken from the `talks_to … limits:` declaration), so the honest
  # side self-throttles to stay inside them and the guarded side can treat
  # any excess as hostile.
  #
  # | Limit | Default | On excess |
  # | --- | --- | --- |
  # | `max_frame` | 1 MiB | violation trap (receiver) / `Error` (sender) |
  # | `max_fds` | 4 per frame | violation trap |
  # | `max_in_flight` | 64 calls | caller waits; callee traps if exceeded |
  # | `rate` | off (calls/s) | caller waits; callee traps beyond 2× `burst` |
  # | `error_budget` | 100 errors total | budget trap |
  # | `error_rate` | 10 errors/s | budget trap |
  # | `timeout` | 30 s per call | `TimeoutError` for the caller |
  struct Limits
    getter max_frame : Int32
    getter max_fds : Int32
    getter max_in_flight : Int32
    getter rate : Float64?
    getter burst : Int32
    getter error_budget : Int32
    getter error_rate : Int32
    getter timeout : Time::Span

    def initialize(*, @max_frame : Int32 = 1 << 20,
                   @max_fds : Int32 = 4,
                   @max_in_flight : Int32 = 64,
                   rate : Number? = nil,
                   burst : Int32? = nil,
                   @error_budget : Int32 = 100,
                   @error_rate : Int32 = 10,
                   @timeout : Time::Span = 30.seconds)
      @rate = rate.try(&.to_f64)
      @burst = burst || ((rate_f = @rate) ? {rate_f.ceil.to_i, 1}.max : 1)
      raise ArgumentError.new("max_frame must be positive") unless @max_frame > 0
      raise ArgumentError.new("max_fds must be 0..255") unless 0 <= @max_fds <= 255
      raise ArgumentError.new("max_in_flight must be positive") unless @max_in_flight > 0
      raise ArgumentError.new("rate must be positive") if (r = @rate) && r <= 0
    end
  end

  # Token bucket used both to *enforce* (callee: `take?`) and to *honor*
  # (caller: `take`) a rate limit.
  class TokenBucket
    @tokens : Float64
    @last : Time::Span

    def initialize(@rate : Float64, @burst : Int32)
      @tokens = @burst.to_f64
      @last = Privsep.monotonic
    end

    # Take a token if one is available.
    def take? : Bool
      refill
      return false if @tokens < 1.0
      @tokens -= 1.0
      true
    end

    # Take a token, sleeping the current fiber until one is available.
    def take : Nil
      until take?
        sleep(((1.0 - @tokens) / @rate).seconds)
      end
    end

    private def refill : Nil
      now = Privsep.monotonic
      @tokens = {@tokens + (now - @last).total_seconds * @rate, @burst.to_f64}.min
      @last = now
    end
  end

  # Callee-side accounting for one edge: rate limit, error budget and
  # in-flight count. Every method raises `BudgetError` when the peer goes
  # over a limit; the edge turns that into a trap.
  class Guard
    getter limits : Limits
    getter errors_total = 0
    getter in_flight = 0
    @bucket : TokenBucket?
    @window_start : Time::Span
    @window_errors : Int32

    def initialize(@limits : Limits)
      # Enforce with one extra burst of tolerance: the honest caller's bucket
      # and this one run on clocks offset by delivery latency, so a call sent
      # exactly on the caller's refill can arrive just before ours. The slack
      # absorbs that jitter; a caller ignoring the limit still trips it.
      @bucket = @limits.rate.try { |rate| TokenBucket.new(rate, @limits.burst * 2) }
      @window_start = Privsep.monotonic
      @window_errors = 0
    end

    # Account one incoming call. Raises on rate or in-flight excess.
    def admit_call! : Nil
      if (b = @bucket) && !b.take?
        raise BudgetError.new("rate limit exceeded (#{@limits.rate} calls/s)")
      end
      if @in_flight >= @limits.max_in_flight
        raise BudgetError.new("too many calls in flight (max #{@limits.max_in_flight})")
      end
      @in_flight += 1
    end

    # Mark one admitted call as finished.
    def finish_call : Nil
      @in_flight -= 1 if @in_flight > 0
    end

    # Account one failed call (the peer's request made the handler raise).
    def record_error! : Nil
      @errors_total += 1
      now = Privsep.monotonic
      if now - @window_start >= 1.second
        @window_start = now
        @window_errors = 0
      end
      @window_errors += 1
      if @errors_total > @limits.error_budget
        raise BudgetError.new("error budget exhausted (#{@errors_total} > #{@limits.error_budget} total)")
      end
      if @window_errors > @limits.error_rate
        raise BudgetError.new("error rate exceeded (#{@window_errors} > #{@limits.error_rate}/s)")
      end
    end
  end
end
