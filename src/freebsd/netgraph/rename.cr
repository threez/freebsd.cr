require "../net"
require "../netgraph"

# Renaming of created interfaces (`add_eiface(name)`, `create_eiface(name)`,
# `eiface_pair(names)`) needs `FreeBSD::Net`. Opt-in:
# `require "freebsd/netgraph/rename"`; without it these raise
# `ArgumentError` when a name is given.
module FreeBSD::Netgraph
  # :nodoc:
  def self.rename_interface(ifname : String, name : String) : Nil
    FreeBSD::Net.interface(ifname).rename(name)
  end
end
