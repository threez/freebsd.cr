require "../spec_helper"
require "../../src/freebsd/kqueue"
require "../../src/freebsd/jail/all" # Kqueue#watch_jail

KQUEUE_ROOT = {{ flag?(:freebsd) }} && LibC.getuid == 0

alias K = FreeBSD::Kqueue

# Waits up to *timeout* for an event matching the block (others are
# skipped, as a supervisor would do).
def kq_wait_for(kq : K, timeout : Time::Span = 5.seconds, & : K::Event -> Bool) : K::Event?
  deadline = K.now + timeout
  loop do
    remaining = deadline - K.now
    return if remaining <= Time::Span.zero
    event = kq.next_event(remaining) || return
    return event if yield event
  end
end
