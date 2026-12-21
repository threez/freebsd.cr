# Entry point for a supervisor's kqueue(2) event source.
#
# Provides:
# - `FreeBSD::Kqueue` — one kqueue per supervisor, read through the fiber
#   scheduler so waiting never blocks other fibers
# - `Kqueue#watch_process` — `EVFILT_PROC`: exit (with the wait status),
#   fork, exec and `track` across forks
# - `Kqueue#watch_signal` — `EVFILT_SIGNAL`
# - `Kqueue#watch_vnode` — `EVFILT_VNODE`: write, delete, rename, attrib,
#   and 15's open / close / read
# - `Kqueue#timer` — `EVFILT_TIMER`, periodic or one-shot
# - `Kqueue#watch_jail` / `#watch_jail_descriptor` — 15's `EVFILT_JAIL` and
#   `EVFILT_JAILDESC`, reporting `FreeBSD::Jail::Event`s. Only there after
#   `require "freebsd/jail/kqueue"` (or `freebsd/jail/all`): this module does not
#   load jail by itself
# - `Kqueue#user` / `#trigger` — `EVFILT_USER`, a wakeup from any thread
#
# ```
# require "freebsd/kqueue"
#
# kq = FreeBSD::Kqueue.new
# child = Process.new("sleep", ["1"])
# kq.watch_process(child.pid, tag: 7)
# kq.timer(1, 250.milliseconds)
# kq.each do |event|
#   case event.filter
#   when .timer? then puts "tick #{event.count}"
#   when .proc?  then break puts "exit: #{event.exit_status}" if event.exited?
#   end
# end
# kq.close
# ```
class FreeBSD::Kqueue
  # True when running on a platform with kqueue(2) (FreeBSD).
  SUPPORTED = {{ flag?(:freebsd) }}
end

require "./fiber_poll"
require "./kqueue/errors"
require "./kqueue/lib_kqueue"
require "./kqueue/event"
require "./kqueue/api"
