require "../../privsep"
require "../../nvlist"

module FreeBSD::Services::PF
  # One port forward: connections to *host_port* (`proto` `"tcp"` or `"udp"`)
  # on the uplink go to *address*:*port*.
  record Forward, proto : String, host_port : Int32, address : String, port : Int32 do
    include ::FreeBSD::Privsep::Fields
  end

  # One guest: the only IPv4 source address its *tap* may send from. An
  # *isolated* guest (untrusted workload, for instance a CI job) may in
  # addition not reach the guest network or the host except for DNS on the
  # gateway; it keeps its way out through the uplink.
  record Guest, tap : String, address : String, isolated : Bool = false do
    include ::FreeBSD::Privsep::Fields
  end

  # One inbound pass for a jail: connections arriving on the uplink for
  # *address*, TCP or UDP ports *first_port*..*last_port*, optionally only from
  # *sources* (IPv4 addresses or CIDR networks; empty: from anywhere).
  record Ingress, proto : String, first_port : Int32, last_port : Int32, address : String, sources : Array(String) do
    include ::FreeBSD::Privsep::Fields
  end

  # A one-to-one mapping: the jail at *address* is reached as *external* and
  # sends from it (`binat on <uplink>`). *external* must be on the policy's
  # list.
  record Binat, external : String, address : String do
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

    # Everything of `rules` plus the jail rules, in one transaction: inbound
    # passes for jail addresses (`ingress`, needs the policy's
    # `ingress_ports`) and one-to-one mappings (`binats`, needs the policy's
    # `binat_externals`). Replaces the whole anchor, so the caller always sends
    # the complete lists.
    rpc apply(forwards : Array(Forward), guests : Array(Guest), ingress : Array(Ingress), binats : Array(Binat)), timeout: 1.minute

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
