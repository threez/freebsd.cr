# Entry point for MAC framework policies (mac(4)) next to Capsicum and
# jails:
#
# - `FreeBSD::MAC::BSDExtended` — mac_bsdextended(4) file system rules by
#   user and group, what ugidfw(8) manages (via libugidfw)
# - `FreeBSD::MAC::PortACL` — mac_portacl(4): who may bind low ports
# - `FreeBSD::MAC::Do` — mac_do(4): credential changes allowed through
#   mdo(1), per jail (`mac_do` in jail specs)
# - `FreeBSD::MAC.loaded?` / `.load` — the policy modules
#
# ```
# require "freebsd/mac"
#
# FreeBSD::MAC.load(:portacl)
# FreeBSD::MAC::PortACL.rules = ["uid:80:tcp:80"]
# FreeBSD::MAC::Do.rules = "gid=0>uid=0"
# FreeBSD::MAC::BSDExtended.add("subject uid 1001 object uid 0 mode rsx")
# ```
#
# Reading works for everyone; changing rules and loading modules needs root.
module FreeBSD::MAC
  # True when running on a platform with these policies (FreeBSD).
  SUPPORTED = {{ flag?(:freebsd) }}
end

require "./sysctl"
require "./kld"
require "./mac/errors"
require "./mac/lib_mac"
require "./mac/policy"
require "./mac/bsdextended"
require "./mac/portacl"
require "./mac/do"
