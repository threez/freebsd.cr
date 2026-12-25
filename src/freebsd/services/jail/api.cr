require "../../privsep"

module FreeBSD::Services::Jail
  # What a client asks for. The service builds the jail itself from this and
  # its `Policy`: the root path, the devfs mount, the securelevel and every
  # parameter not on the policy's allow-list are never the client's.
  #
  # *hostname* the jail's host name; *interface* the b side of the jail's
  # epair (empty: no vnet, the jail has no network); *cpus* a cpu list
  # (`"0-1,4"`, empty: no restriction); *memory* a size (`"2G"`, empty: the
  # policy's maximum); *processes* the process limit (0: the policy's
  # maximum); *params* extra jail parameters as `name=value` strings, each
  # allowed by the policy.
  record Config, name : String, hostname : String, interface : String, cpus : String,
    memory : String, processes : Int32, params : Array(String) do
    include ::FreeBSD::Privsep::Fields
  end

  # A jail the service looks after.
  record Running, name : String, jid : Int32 do
    include ::FreeBSD::Privsep::Fields
  end

  # What a jail uses right now (rctl): resident memory in bytes, processes and
  # CPU in percent of one core.
  record Usage, memory : Int64, processes : Int64, cpu_percent : Int64 do
    include ::FreeBSD::Privsep::Fields
  end

  # The API of the jail service (`FreeBSD::Services::Jail::Api`; its generated
  # `Client` is the typed client). No call runs a command the client chose:
  # `start` and `stop` run the fixed `/bin/sh /etc/rc` and
  # `/bin/sh /etc/rc.shutdown jail` of the jail.
  FreeBSD::Privsep.service Api do
    # Creates the jail (persistent, with the limits, the devfs mount and the
    # epair of *config*) and returns when it exists. It runs nothing yet.
    rpc create(config : Config), timeout: 1.minute
    # Runs `/bin/sh /etc/rc` in the jail and returns when it finished.
    rpc start(name : String), timeout: 6.minutes
    # Runs `/bin/sh /etc/rc.shutdown jail` (at most *timeout_seconds*), then
    # removes the jail and what was set up for it.
    rpc stop(name : String, timeout_seconds : Int32), timeout: 11.minutes
    # Removes the jail at once, killing its processes, and what was set up
    # for it. Nothing happens for a jail that does not exist.
    rpc remove(name : String), timeout: 1.minute
    # The jails of the service, including those adopted after it restarted.
    rpc running, returns: Array(Running)
    # The rctl usage of the jail.
    rpc usage(name : String), returns: Usage

    # The jail is gone (removed by the service, or by something else);
    # *reason* is `"removed"` or `"vanished"`.
    event stopped(name : String, reason : String)

    # The jail went above its *resource* limit (`"memory"`) or started its last
    # allowed process (`"processes"`); *amount* is the limit in bytes or processes. At most one per
    # jail and resource every 10 seconds; needs devd (without it, or for
    # events lost while it restarts, `usage` still tells). Neither limit
    # kills anything: memory above it is paged out, a fork fails.
    event limit(name : String, resource : String, amount : Int64)

    # The request breaks the policy or is malformed. *reason* is readable and
    # specific ("memory above 4294967296 bytes", "no such jail").
    error Invalid, reason : String, benign: true
    # Any other failure; the details stay in the service's log.
    error Failed, operation : String, benign: true
  end
end
