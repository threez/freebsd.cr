# Entry point for the kernel environment (kenv(2)): the loader tunables
# and hints like `kern.maxfiles`, `hw.model` or `vfs.root.mountfrom`, as
# read by kenv(1) and written to /boot/loader.conf.
#
# Provides:
# - `FreeBSD::Kenv.get` / `.get?` / `.[]` — one variable
# - `FreeBSD::Kenv.set` / `.unset` — root on the host
# - `FreeBSD::Kenv.all` / `.dump` — the whole environment (dynamic,
#   loader or static)
# - `FreeBSD::Kenv::LoaderConf` — parse and edit loader.conf style files
#
# ```
# require "freebsd/kenv"
#
# FreeBSD::Kenv["kernel"]              # => "kernel"
# FreeBSD::Kenv.get?("hw.ata.ata_dma") # => nil when not set
# FreeBSD::Kenv.set("my.tunable", "1") # root
# FreeBSD::Kenv.all.each { |name, value| puts "#{name}=#{value}" }
# ```
#
# Reading works for everyone (unless `security.bsd.unprivileged_kenv_read`
# is 0); changing needs root. Names and values are limited to 128 bytes.
module FreeBSD::Kenv
  # True when running on a platform with kenv(2) (FreeBSD).
  SUPPORTED = {{ flag?(:freebsd) }}
end

require "./kenv/errors"
require "./kenv/lib_kenv"
require "./kenv/api"
require "./kenv/loader_conf"
