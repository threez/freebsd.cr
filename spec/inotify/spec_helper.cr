require "../spec_helper"
require "../../src/freebsd/inotify"

alias IN = FreeBSD::Inotify

# True when this FreeBSD has inotify(2) (15 and later): the kernel answers
# inotify_init1 instead of ENOSYS.
{% if flag?(:freebsd) %}
  INOTIFY_AVAILABLE = begin
    fd = LibInotify.inotify_init1(0)
    LibC.close(fd) if fd >= 0
    fd >= 0
  end
{% else %}
  INOTIFY_AVAILABLE = false
{% end %}

def in_now
  {% if compare_versions(Crystal::VERSION, "1.22.0") >= 0 %}
    Time.instant
  {% else %}
    Time.monotonic
  {% end %}
end

# Waits up to *timeout* for an event matching the block (others are
# skipped).
def in_wait_for(inotify : IN, timeout : Time::Span = 5.seconds, & : IN::Event -> Bool) : IN::Event?
  deadline = in_now + timeout
  loop do
    remaining = deadline - in_now
    return if remaining <= Time::Span.zero
    event = inotify.next_event(remaining) || return
    return event if yield event
  end
end
