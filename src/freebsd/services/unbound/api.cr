require "../../privsep"
require "../../nvlist"
require "../../unbound"

module FreeBSD::Services::Unbound
  # One resource record in presentation format, as the control socket
  # prints it: `name. ttl IN type rdata`. For `local_data` the *rdata* of
  # `TXT` is plain text (the service escapes it); every other type is given
  # as written in a zone file.
  record RecordData, name : String, ttl : UInt32, type : String, rdata : String do
    include ::FreeBSD::Privsep::Fields

    def self.from(record : ::FreeBSD::Unbound::Record) : RecordData
      new(record.name, record.ttl.to_u32, record.type, record.rdata)
    end
  end

  # What `status` reports: the version, the pid (nil when unbound did not
  # report one), whether it is running, and the other `key: value` lines.
  record StatusInfo, version : String, pid : UInt32?, running : Bool, fields : Hash(String, String) do
    include ::FreeBSD::Privsep::Fields

    def running? : Bool
      running
    end

    def self.from(status : ::FreeBSD::Unbound::Status) : StatusInfo
      new(status.version, status.pid.try(&.to_u32), status.running?,
        status.fields.reject { |key, _| key.empty? })
    end
  end

  # Control of a local unbound(8) through its remote-control socket. The
  # service holds the connection; the client names zones and records inside
  # the suffixes, types and limits the `Server` was configured with.
  FreeBSD::Privsep.service Api do
    rpc status, returns: StatusInfo
    rpc local_data(record : RecordData)
    rpc local_data_remove(name : String)
    rpc local_zone(name : String, type : String)
    rpc local_zone_remove(name : String)
    rpc list_local_data, returns: Array(RecordData)
    rpc reload
    rpc persist(zone : String), returns: Bool
    rpc unpersist(zone : String), returns: Bool
    # The command, name, type or TTL is not allowed.
    error Denied, command : String, what : String, benign: true
    # `max_records` would be exceeded.
    error LimitExceeded, limit : String, benign: true
    # A name, type or record that cannot be rendered safely.
    error Invalid, what : String, benign: true
    # unbound answered `error ...`.
    error CommandFailed, command : String, response : String
    # The control socket could not be reached.
    error Unreachable
    # `persist` for a zone unbound does not hold.
    error NoSuchZone, zone : String, benign: true
    # `persist` / `unpersist` would touch a file this service did not write.
    error NotManaged, file : String, benign: true
    # An error on the persist directory.
    error PersistFailed, file : String
  end
end
