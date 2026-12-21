require "../../privsep"
require "../../nvlist"
require "../../unbound"

module FreeBSD::Services::Unbound
  # Converter for a list field: libnv has no empty arrays, so the list
  # travels as `{n: count, items: [...]}` with `items` left out when empty.
  module List(T)
    def self.to_nvlist(items : Array(T), builder : ::FreeBSD::NVList::Builder, key : String) : Nil
      builder.nvlist(key) do |child|
        child.number("n", items.size.to_u64)
        child.nvlist_array("items", items) { |item_builder, item| item.to_nvlist_fields(item_builder) } unless items.empty?
      end
    end

    def self.from_nvlist(pull : ::FreeBSD::NVList::PullParser, key : String) : Array(T)
      inner = pull.read_nvlist(key)
      count = inner.read_number("n")
      return [] of T if count == 0
      parsers = inner.read_nvlist_array("items")
      raise ArgumentError.new("list #{key}: count #{count} does not match #{parsers.size} items") unless parsers.size.to_u64 == count
      parsers.map { |item| T.new(item) }
    end
  end

  # A list result.
  struct Items(T)
    include ::FreeBSD::NVList::Serializable

    @[::FreeBSD::NVList::Field(converter: ::FreeBSD::Services::Unbound::List(T))]
    getter items : Array(T)

    def initialize(@items : Array(T))
    end
  end

  # One resource record in presentation format, as the control socket
  # prints it: `name. ttl IN type rdata`. For `local_data` the *rdata* of
  # `TXT` is plain text (the service escapes it); every other type is given
  # as written in a zone file.
  struct RecordData
    include ::FreeBSD::NVList::Serializable

    getter name : String
    getter ttl : UInt32
    getter type : String
    getter rdata : String

    def initialize(@name : String, @ttl : UInt32, @type : String, @rdata : String)
    end

    def self.from(record : ::FreeBSD::Unbound::Record) : RecordData
      new(record.name, record.ttl.to_u32, record.type, record.rdata)
    end
  end

  struct Field
    include ::FreeBSD::NVList::Serializable

    getter key : String
    getter value : String

    def initialize(@key : String, @value : String)
    end
  end

  # What `status` reports.
  struct StatusInfo
    include ::FreeBSD::NVList::Serializable

    getter version : String
    # 0 when unbound did not report one.
    getter pid : UInt32
    getter? running : Bool
    @[::FreeBSD::NVList::Field(converter: ::FreeBSD::Services::Unbound::List(::FreeBSD::Services::Unbound::Field))]
    getter fields : Array(Field)

    def initialize(@version : String, @pid : UInt32, @running : Bool, @fields : Array(Field))
    end

    def self.from(status : ::FreeBSD::Unbound::Status) : StatusInfo
      new(status.version, (status.pid || 0).to_u32, status.running?,
        status.fields.map { |key, value| Field.new(key, value) })
    end
  end
end

# Control of a local unbound(8) through its remote-control socket. The
# service holds the connection; the client names zones and records inside
# the suffixes, types and limits the `Server` was configured with.
FreeBSD::Privsep.service FreeBSD::Services::Unbound::Api do
  rpc status, returns: ::FreeBSD::Services::Unbound::StatusInfo
  rpc local_data(record : ::FreeBSD::Services::Unbound::RecordData)
  rpc local_data_remove(name : String)
  rpc local_zone(name : String, type : String)
  rpc local_zone_remove(name : String)
  rpc list_local_data, returns: ::FreeBSD::Services::Unbound::Items(::FreeBSD::Services::Unbound::RecordData)
  rpc reload
  rpc persist(zone : String), returns: Bool
  rpc unpersist(zone : String), returns: Bool
  # The command, name, type or TTL is not allowed.
  error Denied, command : String, what : String
  # `max_records` would be exceeded.
  error LimitExceeded, limit : String
  # A name, type or record that cannot be rendered safely.
  error Invalid, what : String
  # unbound answered `error ...`.
  error CommandFailed, command : String, response : String
  # The control socket could not be reached.
  error Unreachable
  # `persist` for a zone unbound does not hold.
  error NoSuchZone, zone : String
  # `persist` / `unpersist` would touch a file this service did not write.
  error NotManaged, file : String
  # An error on the persist directory.
  error PersistFailed, file : String
end
