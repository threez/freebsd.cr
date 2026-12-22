# Entry point for netgraph(4) bindings on libnetgraph(3): nodes, hooks and
# messages (generic ones in binary, node-specific ones in ngctl's text
# form, which the kernel parses), and `Netgraph::Bridge` for Ethernet
# bridges with virtual interfaces and NIC uplinks, the netgraph
# alternative to if_bridge + tap/epair.
#
# ```
# The core does not load `FreeBSD::Net`; naming the interfaces `add_eiface`,
# `create_eiface` and `eiface_pair` create needs `freebsd/netgraph/rename`
# (`freebsd/netgraph/all` loads it).
#
# require "freebsd/netgraph/all"
#
# FreeBSD::Netgraph.nodes.map(&.type) # ngctl list
# switch = FreeBSD::Netgraph::Bridge.create("vmswitch") { eiface "jail0" }
# switch.node.msg("getstats 0") # ngctl msg vmswitch: getstats 0
# switch.destroy
# ```
#
# Everything needs root (ng_socket.ko is loaded on first use).
module FreeBSD::Netgraph
  # True when running on a platform with netgraph (FreeBSD).
  SUPPORTED = {{ flag?(:freebsd) }}
end

require "./kld"
require "./fiber_poll"
require "./netgraph/errors"
require "./netgraph/lib_netgraph"
require "./netgraph/node"
require "./netgraph/bridge"
require "./netgraph/ascii"
require "./netgraph/data_hook"
require "./netgraph/typed"
