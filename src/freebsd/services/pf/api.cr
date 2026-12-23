require "../../privsep"
require "../../nvlist"

module FreeBSD::Services::PF
  # One port forward: connections to *host_port* (`proto` `"tcp"` or `"udp"`)
  # on the uplink go to *address*:*port*.
  record Forward, proto : String, host_port : Int32, address : String, port : Int32 do
    include ::FreeBSD::Privsep::Fields
  end

  # One guest: the only IPv4 source address its *tap* may send from.
  record Guest, tap : String, address : String do
    include ::FreeBSD::Privsep::Fields
  end

  # The API of the pf service (`FreeBSD::Services::PF::Api`; its generated
  # `Client` is the typed client). The client sends typed forwards, never rule
  # text; the service checks them against its `Policy` and swaps its anchor in
  # one transaction.
  FreeBSD::Privsep.service Api do
    # Loads pf.ko, enables pf at boot (`pf_enable=YES`), writes the main rule
    # set when there is none (it calls the anchor), loads it, and starts pf.
    # False when an existing main rule set does not call the anchor (the
    # forwards would load but never apply).
    rpc prepare, returns: Bool, timeout: 1.minute
    # Replaces the whole anchor atomically: the fixed rules of the policy and
    # one `rdr` per forward.
    rpc forwards(forwards : Array(Forward)), timeout: 1.minute
    # `forwards` plus per-tap source filters, in one transaction: each guest's
    # tap may only send DHCP requests and packets from its own address (needs
    # the policy's `guest_taps`). Anything else on that tap is dropped before
    # it can match another guest's state.
    rpc rules(forwards : Array(Forward), guests : Array(Guest)), timeout: 1.minute

    # The service is not configured. *reason* is a fixed text.
    error Denied, reason : String, benign: true
    # A forward that breaks the policy; *reason* names the problem ("host
    # port 2222 is forwarded twice") and only quotes numbers and fixed text.
    error Invalid, reason : String, benign: true
    # `max_forwards` would be exceeded.
    error LimitExceeded, limit : String, benign: true
    # Any other failure; the details stay in the service's log.
    error Failed, operation : String, benign: true
  end
end
