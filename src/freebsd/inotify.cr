# Entry point for inotify(2), new in FreeBSD 15: watch files and
# directories for changes without polling and without opening every entry.
#
# Provides:
# - `FreeBSD::Inotify` — an inotify descriptor read through the fiber
#   scheduler (waiting never blocks other fibers)
# - `Inotify#watch(path, events)` / `Inotify#watch(dir, relative_path,
#   events)` — inotify_add_watch(2) and inotify_add_watch_at(2), the latter
#   relative to a directory descriptor so it works in capability mode
# - `Inotify::Mask` / `Inotify::Event` — typed events (create, delete,
#   modify, move with a cookie, open, close, …) with the entry's name
#
# ```
# require "freebsd/inotify"
#
# inotify = FreeBSD::Inotify.new
# inotify.watch("/etc", FreeBSD::Inotify::Mask::Create | FreeBSD::Inotify::Mask::Delete)
# inotify.each do |event|
#   puts "#{event.mask} #{event.name}"
# end
# ```
class FreeBSD::Inotify
  # True when running on a platform with inotify(2) (FreeBSD 15 or later).
  SUPPORTED = {{ flag?(:freebsd) }}
end

require "./fiber_poll"
require "./inotify/errors"
require "./inotify/lib_inotify"
require "./inotify/event"
require "./inotify/api"
