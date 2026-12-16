module FreeBSD::PF
  # Where a rule sends matching packets for shaping: dummynet pipe or
  # queue *number* (`dnpipe 1`, `dnqueue 1`), and *reply_number* for the
  # traffic in the other direction of the state (`dnpipe (1, 2)`; 0 for
  # the same). The pipes and queues are made with `FreeBSD::Dummynet`.
  record DummynetTarget, number : UInt16, reply_number : UInt16 = 0_u16, queue : Bool = false do
    # A pipe target (`dnpipe`).
    def self.pipe(number : Int, reply_number : Int = 0) : DummynetTarget
      new(check(number), check(reply_number), false)
    end

    # A queue target (`dnqueue`).
    def self.queue(number : Int, reply_number : Int = 0) : DummynetTarget
      new(check(number), check(reply_number), true)
    end

    private def self.check(number : Int) : UInt16
      return number.to_u16 if 0 <= number <= UInt16::MAX
      raise InvalidError.new("dummynet", "dummynet numbers are 0..65535, not #{number}")
    end

    # :nodoc:
    def self.from_kernel(number : UInt16, reply_number : UInt16, flags : UInt32) : DummynetTarget?
      return if number.zero? && reply_number.zero?
      new(number, reply_number, flags & K::PFRULE_DN_IS_QUEUE != 0)
    end

    # :nodoc:
    def flags : UInt32
      (queue ? K::PFRULE_DN_IS_QUEUE : K::PFRULE_DN_IS_PIPE).to_u32
    end

    # As pfctl prints it: `dnpipe 1`, `dnqueue(1, 2)`.
    def to_s(io : IO) : Nil
      io << (queue ? "dnqueue" : "dnpipe")
      if reply_number.zero?
        io << ' ' << number
      else
        io << '(' << number << ", " << reply_number << ')'
      end
    end
  end
end
