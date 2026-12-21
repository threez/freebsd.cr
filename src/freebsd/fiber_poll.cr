# Waits for a file descriptor to become readable without blocking the
# thread, for descriptors that Crystal's own event loop cannot register
# (a kqueue or inotify descriptor rejects the write filter that the loop
# adds on Crystal 1.21, and `wait_readable` is not public API anyway).
#
# The fiber polls readiness with poll(2) at zero timeout and sleeps between
# polls, backing off from 1 ms to 10 ms, so other fibers run while it waits.
# Latency is therefore at most about 10 ms when the descriptor was idle.
#
# Cost: every waiting fiber wakes up to 100 times a second for as long as it
# waits, and `wait` without a timeout never gives up (only the owner closing,
# which the block reports, ends it). Pass a timeout when the peer is not
# trusted to produce events.
module FreeBSD::FiberPoll
  lib LibPoll
    struct PollFd
      fd : Int32
      events : Int16
      revents : Int16
    end

    fun poll(fds : PollFd*, nfds : UInt32, timeout : Int32) : Int32
  end

  POLLIN = 0x0001_i16

  enum Result
    Ready
    Timeout
    Closed
  end

  # True when *fd* has data (or a hang-up/error that a read would report)
  # right now.
  def self.readable?(fd : Int32) : Bool
    pfd = LibPoll::PollFd.new(fd: fd, events: POLLIN, revents: 0_i16)
    loop do
      n = LibPoll.poll(pointerof(pfd), 1_u32, 0)
      return pfd.revents != 0 if n > 0
      return false if n == 0
      next if Errno.value == Errno::EINTR
      return true # let the read report the error
    end
  end

  # Waits until *fd* is readable, *timeout* passes (nil waits forever) or
  # the block returns true (the owner was closed).
  def self.wait(fd : Int32, timeout : Time::Span?, & : -> Bool) : Result
    started = Time.monotonic
    delay = 1.millisecond
    loop do
      return Result::Closed if yield
      return Result::Ready if readable?(fd)
      if timeout
        left = timeout - (Time.monotonic - started)
        return Result::Timeout if left <= Time::Span.zero
        sleep Math.min(delay, left)
      else
        sleep delay
      end
      delay = Math.min(delay * 2, 10.milliseconds)
    end
  end
end
