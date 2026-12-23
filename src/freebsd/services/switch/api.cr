require "../../privsep"
require "../../nvlist"

module FreeBSD::Services::Switch
  # The API of the switch service (`FreeBSD::Services::Switch::Api`; its
  # generated `Client` is the typed client): the bridge guests are attached
  # to and the tap each guest owns. A tap belongs to an owner (a guest name)
  # when its interface description is the policy's description of that owner;
  # the description is the ownership marker, so the service never touches an
  # interface it did not tag.
  FreeBSD::Privsep.service Api do
    # Loads the configured kernel modules and sysctls, creates the bridge
    # with its address and brings it up. True when the bridge was created.
    rpc prepare, returns: Bool, timeout: 1.minute
    # *current* when that tap exists and carries *owner*'s description (it
    # is put on the bridge if it is not a member), otherwise a new tap with
    # that description, a member of the bridge. *current* may be empty.
    rpc tap(owner : String, current : String), returns: String
    # Destroys *tap* if it carries *owner*'s description; a missing tap is
    # not an error.
    rpc destroy_tap(owner : String, tap : String)
    # An epair for a jail: *current* (its host side, `epairNa`) when it exists
    # and carries *owner*'s description, otherwise a new epair with that
    # description on both sides, the host side a member of the bridge (a
    # private port with `private_ports`) with the bridge's MTU. Returns the
    # host side; the jail side is the same name ending in `b`. Needs
    # `max_epairs` > 0.
    rpc epair(owner : String, current : String), returns: String
    # Destroys the epair whose host side is *epair* if it carries *owner*'s
    # description (both sides go); a missing epair is not an error.
    rpc destroy_epair(owner : String, epair : String)
    # The netgraph equivalent of `epair`: an `ng_eiface` on the policy's
    # netgraph bridge, tagged with *owner*'s description and the bridge's MTU.
    # Returns the interface name (`ngeth0`). Needs `ng_bridge` and
    # `max_eifaces` > 0. ng_bridge has no private ports or static entries, so
    # `bind_tap` does not apply to it.
    rpc eiface(owner : String, current : String), returns: String
    # Removes *eiface* if it carries *owner*'s description; a missing one is
    # not an error.
    rpc destroy_eiface(owner : String, eiface : String)
    # Ties *owner*'s *tap* to one MAC and one IPv4 address (needs the policy's
    # `private_ports`): the tap becomes a private port, the MAC a static
    # bridge entry on it, the address a permanent neighbor entry on the
    # bridge. *tap* may also be the host side of an epair; its jail side gets
    # the MAC too (bind before the jail side is handed over). An earlier
    # binding is replaced. Denied when the tap
    # is not the owner's, the MAC or address is bound elsewhere, or private
    # ports are off; Invalid when *mac* or *address* is not acceptable.
    rpc bind_tap(owner : String, tap : String, mac : String, address : String)
    # Whether the bridge exists and is up.
    rpc bridge_up, returns: Bool

    # The service is not configured (no bridge), or the tap is not the
    # owner's. *reason* is a fixed text.
    error Denied, reason : String, benign: true
    # A malformed owner or tap name. *reason* is a fixed text.
    error Invalid, reason : String, benign: true
    # `max_taps` would be exceeded.
    error LimitExceeded, limit : String, benign: true
    # Any other failure; the details stay in the service's log.
    error Failed, operation : String, benign: true
  end
end
