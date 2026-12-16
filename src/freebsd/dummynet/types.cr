require "socket"

module FreeBSD::Dummynet
  # Which header fields split traffic into separate flows (dnctl's
  # `mask`): each distinct masked value gets its own queue (on a queue) or
  # its own scheduler instance and link (on a pipe or scheduler). IPv4
  # addresses, ports and the protocol are bit masks; IPv6 addresses are
  # prefix lengths.
  #
  # ```
  # Dummynet::Mask.new(dst_ip: 0xffffffff) # one flow per destination
  # Dummynet::Mask.new(src_ip: 0xffffff00, proto: 0xff)
  # Dummynet::Mask.all # every 5-tuple
  # ```
  struct Mask
    getter src_ip : UInt32
    getter dst_ip : UInt32
    getter src_port : UInt16
    getter dst_port : UInt16
    getter proto : UInt8
    # IPv6 source and destination prefix lengths (0..128).
    getter src_ip6 : Int32
    getter dst_ip6 : Int32
    # The IPv6 flow label (20 bits).
    getter flow_id : UInt32
    # Separate the queue number too (`mask queue`).
    getter? queue : Bool

    def initialize(*, src_ip : Int = 0, dst_ip : Int = 0, src_port : Int = 0, dst_port : Int = 0,
                   proto : Int = 0, src_ip6 : Int = 0, dst_ip6 : Int = 0, flow_id : Int = 0,
                   @queue : Bool = false)
      Mask.check("src_ip", src_ip, UInt32::MAX)
      Mask.check("dst_ip", dst_ip, UInt32::MAX)
      Mask.check("src_port", src_port, UInt16::MAX)
      Mask.check("dst_port", dst_port, UInt16::MAX)
      Mask.check("proto", proto, UInt8::MAX)
      Mask.check("src_ip6", src_ip6, 128)
      Mask.check("dst_ip6", dst_ip6, 128)
      Mask.check("flow_id", flow_id, 0xfffff)
      @src_ip = src_ip.to_u32
      @dst_ip = dst_ip.to_u32
      @src_port = src_port.to_u16
      @dst_port = dst_port.to_u16
      @proto = proto.to_u8
      @src_ip6 = src_ip6.to_i32
      @dst_ip6 = dst_ip6.to_i32
      @flow_id = flow_id.to_u32
    end

    # Every address, port and protocol bit (`mask all`).
    def self.all : Mask
      new(src_ip: UInt32::MAX, dst_ip: UInt32::MAX, src_port: UInt16::MAX, dst_port: UInt16::MAX,
        proto: UInt8::MAX, src_ip6: 128, dst_ip6: 128, flow_id: 0xfffff)
    end

    # :nodoc:
    def self.check(what : String, value : Int, max : Int) : Nil
      return if 0 <= value <= max
      raise InvalidError.new("mask", "mask #{what} must be 0..#{max}, not #{value}")
    end

    # True when nothing is masked (a single flow).
    def empty? : Bool
      src_ip.zero? && dst_ip.zero? && src_port.zero? && dst_port.zero? && proto.zero? &&
        src_ip6.zero? && dst_ip6.zero? && flow_id.zero? && !queue?
    end

    # :nodoc:
    def ipv6? : Bool
      !(src_ip6.zero? && dst_ip6.zero? && flow_id.zero?)
    end

    def to_s(io : IO) : Nil
      parts = [] of String
      parts << "queue" if queue?
      parts << "src-ip 0x#{src_ip.to_s(16).rjust(8, '0')}" unless src_ip.zero?
      parts << "dst-ip 0x#{dst_ip.to_s(16).rjust(8, '0')}" unless dst_ip.zero?
      parts << "src-ip6 /#{src_ip6}" unless src_ip6.zero?
      parts << "dst-ip6 /#{dst_ip6}" unless dst_ip6.zero?
      parts << "flow-id 0x#{flow_id.to_s(16)}" unless flow_id.zero?
      parts << "src-port 0x#{src_port.to_s(16)}" unless src_port.zero?
      parts << "dst-port 0x#{dst_port.to_s(16)}" unless dst_port.zero?
      parts << "proto 0x#{proto.to_s(16)}" unless proto.zero?
      io << "mask " << (parts.empty? ? "none" : parts.join(' '))
    end
  end

  # Random Early Detection for a queue (dnctl's `red` / `gred`): drop with
  # a probability growing from 0 at *min_threshold* to *max_probability* at
  # *max_threshold* (packets, or bytes for a queue sized in bytes) of the
  # average queue length; *weight* (0..1) is the averaging weight. Gentle
  # RED keeps dropping more gently between *max_threshold* and twice it.
  record Red, weight : Float64, min_threshold : Int32, max_threshold : Int32,
    max_probability : Float64, gentle : Bool = false do
    def to_s(io : IO) : Nil
      io << (gentle ? "gred " : "red ") << weight << '/' << min_threshold << '/' << max_threshold << '/' << max_probability
    end
  end

  # CoDel active queue management for a queue (dnctl's `codel`). Values
  # left nil use the kernel's defaults (target 5 ms, interval 100 ms).
  record Codel, target : Time::Span? = nil, interval : Time::Span? = nil, ecn : Bool = false do
    # :nodoc:
    NAME = "codel"

    # :nodoc:
    def kernel_name : String
      NAME
    end

    # :nodoc:
    def to_par : StaticArray(Int64, 10)
      par = StaticArray(Int64, 10).new(-1_i64)
      par[0] = Dummynet.us(target)
      par[1] = Dummynet.us(interval)
      par[2] = ecn ? 1_i64 : 0_i64
      par
    end

    # :nodoc:
    def self.from_par(par : StaticArray(Int64, 10)) : Codel
      new(par[0].microseconds, par[1].microseconds, par[2] & 1 != 0)
    end
  end

  # PIE active queue management for a queue (dnctl's `pie`). Values left
  # nil use the kernel's defaults (target 15 ms, tupdate 15 ms, max_burst
  # 150 ms, alpha 0.125, beta 1.25, max_ecn_threshold 0.1).
  record Pie, target : Time::Span? = nil, tupdate : Time::Span? = nil, max_burst : Time::Span? = nil,
    max_ecn_threshold : Float64? = nil, alpha : Float64? = nil, beta : Float64? = nil,
    ecn : Bool = false, capdrop : Bool = true, on_off : Bool = false,
    dequeue_rate_estimation : Bool = true, derandomize : Bool = true do
    # :nodoc:
    NAME = "pie"

    # :nodoc:
    def kernel_name : String
      NAME
    end

    # :nodoc:
    def to_par : StaticArray(Int64, 10)
      Dummynet.pie_par(target, tupdate, max_burst, max_ecn_threshold, alpha, beta,
        ecn, capdrop, on_off, dequeue_rate_estimation, derandomize)
    end

    # :nodoc:
    def self.from_par(par : StaticArray(Int64, 10)) : Pie
      flags = par[6]
      new(par[0].microseconds, par[1].microseconds, par[2].microseconds,
        par[3] / Dummynet::PIE_SCALE, par[4] / Dummynet::PIE_SCALE, par[5] / Dummynet::PIE_SCALE,
        flags & 1 != 0, flags & 2 != 0, flags & 4 != 0, flags & 8 != 0, flags & 16 != 0)
    end
  end

  # An active queue management algorithm for a queue.
  alias Aqm = Codel | Pie

  # Parameters of the `fq_codel` scheduler (flow-queueing CoDel). Values
  # left nil use the kernel's defaults (target 5 ms, interval 100 ms,
  # quantum 1514, limit 10240, flows 1024).
  record FqCodel, target : Time::Span? = nil, interval : Time::Span? = nil, ecn : Bool = true,
    quantum : Int32? = nil, limit : Int32? = nil, flows : Int32? = nil do
    # :nodoc:
    NAME = "fq_codel"

    # :nodoc:
    def kernel_name : String
      NAME
    end

    # :nodoc:
    def to_par : StaticArray(Int64, 10)
      par = StaticArray(Int64, 10).new(-1_i64)
      par[0] = Dummynet.us(target)
      par[1] = Dummynet.us(interval)
      par[2] = ecn ? 1_i64 : 0_i64
      par[3] = quantum.try(&.to_i64) || -1_i64
      par[4] = limit.try(&.to_i64) || -1_i64
      par[5] = flows.try(&.to_i64) || -1_i64
      par
    end

    # :nodoc:
    def self.from_par(par : StaticArray(Int64, 10)) : FqCodel
      new(par[0].microseconds, par[1].microseconds, par[2] & 1 != 0, par[3].to_i32!, par[4].to_i32!, par[5].to_i32!)
    end
  end

  # Parameters of the `fq_pie` scheduler (flow-queueing PIE). Values left
  # nil use the kernel's defaults.
  record FqPie, target : Time::Span? = nil, tupdate : Time::Span? = nil, max_burst : Time::Span? = nil,
    max_ecn_threshold : Float64? = nil, alpha : Float64? = nil, beta : Float64? = nil,
    ecn : Bool = true, capdrop : Bool = true, on_off : Bool = false,
    dequeue_rate_estimation : Bool = false, derandomize : Bool = true,
    quantum : Int32? = nil, limit : Int32? = nil, flows : Int32? = nil do
    # :nodoc:
    NAME = "fq_pie"

    # :nodoc:
    def kernel_name : String
      NAME
    end

    # :nodoc:
    def to_par : StaticArray(Int64, 10)
      par = Dummynet.pie_par(target, tupdate, max_burst, max_ecn_threshold, alpha, beta,
        ecn, capdrop, on_off, dequeue_rate_estimation, derandomize)
      par[7] = quantum.try(&.to_i64) || -1_i64
      par[8] = limit.try(&.to_i64) || -1_i64
      par[9] = flows.try(&.to_i64) || -1_i64
      par
    end

    # :nodoc:
    def self.from_par(par : StaticArray(Int64, 10)) : FqPie
      flags = par[6]
      new(par[0].microseconds, par[1].microseconds, par[2].microseconds,
        par[3] / Dummynet::PIE_SCALE, par[4] / Dummynet::PIE_SCALE, par[5] / Dummynet::PIE_SCALE,
        flags & 1 != 0, flags & 2 != 0, flags & 4 != 0, flags & 8 != 0, flags & 16 != 0,
        par[7].to_i32!, par[8].to_i32!, par[9].to_i32!)
    end
  end

  # Parameters of a scheduler type that takes them.
  alias SchedulerParams = FqCodel | FqPie

  # :nodoc:
  PIE_SCALE = 1 << 13

  # :nodoc:
  def self.us(span : Time::Span?) : Int64
    return -1_i64 unless span
    raise InvalidError.new("aqm", "times must not be negative, not #{span}") if span.negative?
    span.total_microseconds.to_i64
  end

  # :nodoc:
  def self.pie_par(target, tupdate, max_burst, max_ecn_threshold, alpha, beta,
                   ecn, capdrop, on_off, dre, derand) : StaticArray(Int64, 10)
    par = StaticArray(Int64, 10).new(-1_i64)
    par[0] = us(target)
    par[1] = us(tupdate)
    par[2] = us(max_burst)
    par[3] = max_ecn_threshold.try { |value| (value * PIE_SCALE).to_i64 } || -1_i64
    par[4] = alpha.try { |value| (value * PIE_SCALE).to_i64 } || -1_i64
    par[5] = beta.try { |value| (value * PIE_SCALE).to_i64 } || -1_i64
    flags = 0_i64
    flags |= 1 if ecn
    flags |= 2 if capdrop
    flags |= 4 if on_off
    flags |= 8 if dre
    flags |= 16 if derand
    par[6] = flags
    par
  end

  # One flow of a pipe, queue or scheduler: the masked header fields that
  # identify it and its counters (a row of `dnctl pipe show`).
  record Flow, bucket : UInt32, protocol : UInt8, source : Socket::IPAddress,
    destination : Socket::IPAddress, flow_id : UInt32, packets : UInt64, bytes : UInt64,
    queued_packets : UInt32, queued_bytes : UInt32, drops : UInt32

  # How long a queue may grow before packets are dropped.
  record QueueSize, value : Int32, bytes : Bool do
    def to_s(io : IO) : Nil
      bytes ? (io << value << " B") : (io << value << " slots")
    end
  end

  # A pipe (`dnctl pipe N`): a link with a fixed bandwidth, delay and
  # loss rate, fed by a single FIFO queue per flow.
  struct Pipe
    getter number : Int32
    # Bits per second, 0 for unlimited.
    getter bandwidth : UInt32
    getter delay : Time::Span
    # Bytes sent at full speed after the link was idle (`burst`).
    getter burst : UInt64
    getter queue_size : QueueSize
    # Probability (0..1) a packet is dropped at random (`plr`).
    getter packet_loss : Float64
    getter mask : Mask?
    getter buckets : UInt32
    getter red : Red?
    getter aqm : Aqm?
    getter? ecn : Bool
    # Drop without reporting an error to the sender (`noerror`).
    getter? no_error : Bool
    getter flows : Array(Flow)

    def initialize(@number, @bandwidth, @delay, @burst, @queue_size, @packet_loss, @mask, @buckets,
                   @red, @aqm, @ecn, @no_error, @flows)
    end
  end

  # A queue (`dnctl queue N`, a flowset): classifies packets into flows
  # with its mask and feeds them, with a weight, to a scheduler.
  struct Queue
    getter number : Int32
    getter scheduler : Int32
    # WF2Q+ weight (1..100), or the `prio` scheduler's priority etc.
    getter weight : Int32
    getter lmax : Int32
    getter priority : Int32
    getter queue_size : QueueSize
    getter packet_loss : Float64
    getter mask : Mask?
    getter buckets : UInt32
    getter red : Red?
    getter aqm : Aqm?
    getter? ecn : Bool
    getter? no_error : Bool
    getter flows : Array(Flow)

    def initialize(@number, @scheduler, @weight, @lmax, @priority, @queue_size, @packet_loss, @mask,
                   @buckets, @red, @aqm, @ecn, @no_error, @flows)
    end
  end

  # A scheduler (`dnctl sched N`) and the link it sends on. Pipe N is
  # backed by scheduler N (WF2Q+), so it appears here as well.
  struct Scheduler
    getter number : Int32
    # The scheduler type: `"WF2Q+"`, `"FIFO"`, `"QFQ"`, `"RR"`, `"PRIO"`,
    # `"FQ_CODEL"` or `"FQ_PIE"`.
    getter type : String
    getter mask : Mask?
    getter buckets : UInt32
    # Scheduler instances (one per masked flow).
    getter instances : UInt32
    getter bandwidth : UInt32
    getter delay : Time::Span
    getter burst : UInt64
    # The queues attached to it.
    getter queues : Array(Int32)
    getter params : SchedulerParams?
    getter flows : Array(Flow)

    def initialize(@number, @type, @mask, @buckets, @instances, @bandwidth, @delay, @burst, @queues, @params, @flows)
    end
  end
end
