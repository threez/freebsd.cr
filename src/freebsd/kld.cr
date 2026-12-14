# Entry point for the kernel linker (kld(4)): kernel modules, like
# kldload(8), kldunload(8) and kldstat(8).
#
# Provides:
# - `FreeBSD::Kld.files` / `.find` / `.file` — loaded files (`LinkerFile`)
# - `FreeBSD::Kld.modules` / `.module?` — modules in them (`KernelModule`)
# - `FreeBSD::Kld.loaded?` — a file or a built-in module of that name
# - `FreeBSD::Kld.load` / `.ensure_loaded` / `.unload` — root on the host
# - `FreeBSD::Kld.symbol` — kernel symbol lookup (kldsym(2))
#
# ```
# require "freebsd/kld"
#
# FreeBSD::Kld.files.each { |file| puts file } # like kldstat
# FreeBSD::Kld.loaded?("if_bridge")            # loaded or built in
# FreeBSD::Kld.ensure_loaded("if_disc")        # kldload -n (root)
# FreeBSD::Kld.unload("if_disc")               # kldunload (root)
# ```
#
# Listing works for everyone, also in jails; loading and unloading need
# root on the host and a securelevel of 0 or below.
module FreeBSD::Kld
  # True when running on a platform with kld(4) (FreeBSD).
  SUPPORTED = {{ flag?(:freebsd) }}
end

require "./kld/errors"
require "./kld/lib_kld"
require "./kld/api"
