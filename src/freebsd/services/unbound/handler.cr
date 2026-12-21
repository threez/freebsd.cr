require "./api"
require "../../safe_fs"
require "../../capsicum/directory"

module FreeBSD::Services::Unbound
  # Answers `Api` by driving a `FreeBSD::Unbound::Control` and, for
  # `persist`, a directory descriptor.
  #
  # Everything is denied until configured:
  #
  # - *zones*: DNS suffixes the client may touch. A name is allowed when it
  #   equals a suffix or lies below it (`lab.example` allows `web.lab.example`).
  #   `list_local_data` shows only records below them.
  # - *record_types*: record types `local_data` accepts (`A`, `AAAA`, `TXT`, ...).
  # - *zone_types*: local-zone types `local_zone` accepts (default: `static`).
  # - *max_ttl*, *max_records*: the largest TTL, and the most records that may
  #   exist below the allowed suffixes at once.
  # - *persist_dir*: a directory descriptor (the conf.d directory) opened by
  #   the launcher, an `IO::FileDescriptor` or the `Capsicum::Directory` of a
  #   `directory` directive; `persist` / `unpersist` are denied without it.
  # - *status*, *reload*: allow the commands of that name.
  #
  # The control channel is built by the launcher before the process drops
  # its privileges; use `Control.at(directory, name)` for a process in
  # capability mode (see the README).
  class Server < Api::Handler
    getter zones : Array(String)
    getter record_types : Set(String)
    getter zone_types : Set(::FreeBSD::Unbound::ZoneType)
    getter max_ttl : Int32
    getter max_records : Int32

    # Longest conf.d file name (the temporary file adds about 30 bytes).
    private MAX_FILE_NAME =       200
    private MAX_FILE_SIZE = 1_048_576

    def initialize(@control : ::FreeBSD::Unbound::Control, *,
                   zones : Enumerable(String) = [] of String,
                   record_types : Enumerable(String) = [] of String,
                   zone_types : Enumerable(::FreeBSD::Unbound::ZoneType) = [::FreeBSD::Unbound::ZoneType::Static],
                   @max_ttl : Int32 = 86_400,
                   @max_records : Int32 = 1000,
                   @persist_dir : (IO::FileDescriptor | ::FreeBSD::Capsicum::Directory)? = nil,
                   @status : Bool = false,
                   @reload : Bool = false)
      @zones = zones.map { |zone| ::FreeBSD::Unbound::Record.fqdn(zone).downcase }.uniq!
      @record_types = record_types.map do |type|
        upper = type.upcase
        raise ArgumentError.new("bad record type #{type.inspect}") unless upper.matches?(/\A[A-Z0-9]+\z/)
        upper
      end.to_set
      @zone_types = zone_types.to_set
      @lock = Mutex.new
    end

    def status : StatusInfo
      deny("status", "") unless @status
      StatusInfo.from(control(&.status))
    end

    def local_data(record : RecordData) : Nil
      name = allowed_name("local_data", record.name)
      type = record.type.upcase
      deny("local_data", record.type) unless @record_types.includes?(type)
      deny("local_data", "ttl #{record.ttl}") if record.ttl > @max_ttl
      built = build(name, record.ttl.to_i32, type, record.rdata)
      @lock.synchronize do
        control do |control|
          held = owned_records(control.list_local_data)
          if held.none? { |existing| same?(existing, built) } && held.size >= @max_records
            raise Api::LimitExceeded.new(limit: "max_records")
          end
          control.local_data(built)
        end
      end
    end

    def local_data_remove(name : String) : Nil
      owner = allowed_name("local_data_remove", name)
      @lock.synchronize { control(&.local_data_remove(owner)) }
    end

    def local_zone(name : String, type : String) : Nil
      owner = allowed_name("local_zone", name)
      kind = begin
        ::FreeBSD::Unbound::ZoneType.parse_keyword(type)
      rescue ::FreeBSD::Unbound::InvalidError
        raise Api::Invalid.new(what: "local-zone type")
      end
      deny("local_zone", type) unless @zone_types.includes?(kind)
      @lock.synchronize { control(&.local_zone(owner, kind)) }
    end

    def local_zone_remove(name : String) : Nil
      owner = allowed_name("local_zone_remove", name)
      @lock.synchronize { control(&.local_zone_remove(owner)) }
    end

    def list_local_data : Array(RecordData)
      deny("list_local_data", "") if @zones.empty?
      records = control { |control| owned_records(control.list_local_data) }
      records.map { |record| RecordData.from(record) }
    end

    def reload : Nil
      deny("reload", "") unless @reload
      @lock.synchronize { control(&.reload) }
    end

    def persist(zone : String) : Bool
      dir = persist_dir("persist")
      name = allowed_name("persist", zone)
      file = file_name(name)
      @lock.synchronize do
        text = control { |control| zone_text(control, name) }
        write_managed(dir, file, text)
      end
    end

    def unpersist(zone : String) : Bool
      dir = persist_dir("unpersist")
      file = file_name(allowed_name("unpersist", zone))
      @lock.synchronize { remove_managed(dir, file) }
    end

    # The config text of the zone *name* as unbound holds it now.
    private def zone_text(control : ::FreeBSD::Unbound::Control, name : String) : String
      zones = control.list_local_zones
      held = zones.find { |(zone_name, _)| zone_name.downcase == name }
      raise Api::NoSuchZone.new(zone: name) unless held
      zone = ::FreeBSD::Unbound::Zone.new(name, held[1])
      # Records of a more specific zone belong to its own file.
      deeper = zones.map { |(zone_name, _)| zone_name.downcase }.select { |other| other != name && under?(other, name) }
      control.list_local_data.each do |record|
        owner = record.name.downcase
        next unless under?(owner, name)
        next if deeper.any? { |other| under?(owner, other) }
        zone << record
      end
      zone.config_text
    end

    private def persist_dir(command : String) : Int32
      dir = @persist_dir
      deny(command, "no persist directory") unless dir
      dir.fd
    end

    # `lab.example.` -> `lab.example.conf`: the name is a validated fqdn, so
    # it holds only letters, digits, `_`, `-`, `*` and dots and cannot name a
    # path; `*` is refused here.
    private def file_name(zone : String) : String
      file = "#{zone.chomp('.')}.conf"
      raise Api::Invalid.new(what: "zone name") if file == ".conf" || file.bytesize > MAX_FILE_NAME || file.includes?('*')
      file
    end

    # Writes *text* unless the file holds it already; refuses to replace a
    # file that was not written by this library (it lacks the header).
    private def write_managed(dir : Int32, file : String, text : String) : Bool
      existing = read_managed(dir, file)
      return false if existing == text
      ::FreeBSD::SafeFS.replace_file(dir, file, text.to_slice, mode: 0o644)
      true
    rescue ex : ::FreeBSD::SafeFS::Error
      STDERR.puts "services/unbound: persist #{file}: #{ex.message}"
      raise Api::PersistFailed.new(file: file)
    end

    private def remove_managed(dir : Int32, file : String) : Bool
      return false unless read_managed(dir, file)
      if ::FreeBSD::SafeFS::LibSafeFS.unlinkat(dir, file, 0) != 0
        errno = Errno.value
        return false if errno.enoent?
        STDERR.puts "services/unbound: unpersist #{file}: #{errno.message}"
        raise Api::PersistFailed.new(file: file)
      end
      true
    rescue ex : ::FreeBSD::SafeFS::Error
      STDERR.puts "services/unbound: unpersist #{file}: #{ex.message}"
      raise Api::PersistFailed.new(file: file)
    end

    # The content of *file* when it is a regular file written by this
    # library, nil when it does not exist; `NotManaged` for anything else
    # (a foreign file, a symlink, a device).
    private def read_managed(dir : Int32, file : String) : String?
      flags = ::FreeBSD::SafeFS::O_RDONLY | ::FreeBSD::SafeFS::O_NOFOLLOW | ::FreeBSD::SafeFS::O_NONBLOCK |
              ::FreeBSD::SafeFS::O_NOCTTY | ::FreeBSD::SafeFS::O_CLOEXEC
      fd = ::FreeBSD::SafeFS::LibSafeFS.openat(dir, file, flags)
      if fd < 0
        errno = Errno.value
        return if errno.enoent?
        raise Api::NotManaged.new(file: file) if ::FreeBSD::SafeFS.symlink_errno?(errno)
        STDERR.puts "services/unbound: open #{file}: #{errno.message}"
        raise Api::PersistFailed.new(file: file)
      end
      begin
        stat = uninitialized LibC::Stat
        raise Api::PersistFailed.new(file: file) if LibC.fstat(fd, pointerof(stat)) != 0
        raise Api::NotManaged.new(file: file) unless ::FreeBSD::SafeFS.regular?(stat) && stat.st_size <= MAX_FILE_SIZE
        out = IO::Memory.new
        buffer = Bytes.new(16384)
        loop do
          n = LibC.read(fd, buffer.to_unsafe, buffer.size)
          if n < 0
            next if Errno.value.eintr?
            raise Api::PersistFailed.new(file: file)
          end
          break if n == 0
          out.write(buffer[0, n])
          raise Api::NotManaged.new(file: file) if out.bytesize > MAX_FILE_SIZE
        end
        text = out.to_s
        raise Api::NotManaged.new(file: file) unless text.starts_with?(::FreeBSD::Unbound::Config::HEADER)
        text
      ensure
        LibC.close(fd)
      end
    end

    # The normalized (fqdn, lower case) *name* when it lies below an allowed
    # suffix; `Denied` otherwise, `Invalid` for a name that is not a valid fqdn.
    private def allowed_name(command : String, name : String) : String
      owner = begin
        ::FreeBSD::Unbound::Record.fqdn(name).downcase
      rescue ::FreeBSD::Unbound::InvalidError
        raise Api::Invalid.new(what: "name")
      end
      deny(command, owner) unless @zones.any? { |zone| under?(owner, zone) }
      owner
    end

    # True when *name* is *zone* or below it (both fully qualified, lower case).
    private def under?(name : String, zone : String) : Bool
      zone == "." || name == zone || name.ends_with?(".#{zone}")
    end

    private def owned_records(records : Array(::FreeBSD::Unbound::Record)) : Array(::FreeBSD::Unbound::Record)
      records.select { |record| @zones.any? { |zone| under?(record.name.downcase, zone) } }
    end

    private def same?(a : ::FreeBSD::Unbound::Record, b : ::FreeBSD::Unbound::Record) : Bool
      a.key == b.key && a.rdata == b.rdata
    end

    # The typed constructors check the rdata of the types they know; other
    # types go through the raw constructor (no quotes, no line breaks, no
    # trailing backslash).
    private def build(name : String, ttl : Int32, type : String, rdata : String) : ::FreeBSD::Unbound::Record
      record = ::FreeBSD::Unbound::Record
      case type
      when "A"     then record.a(name, rdata, ttl)
      when "AAAA"  then record.aaaa(name, rdata, ttl)
      when "CNAME" then record.cname(name, rdata, ttl)
      when "NS"    then record.ns(name, rdata, ttl)
      when "PTR"   then record.ptr(name, rdata, ttl)
      when "TXT"   then record.txt(name, rdata, ttl)
      when "MX"
        preference, _, target = rdata.partition(' ')
        number = preference.to_i?
        raise ::FreeBSD::Unbound::InvalidError.new("bad MX data") unless number
        record.mx(name, number, target.strip, ttl)
      else
        record.new(name, ttl, type, rdata)
      end
    rescue ::FreeBSD::Unbound::InvalidError
      raise Api::Invalid.new(what: "record")
    end

    private def deny(command : String, what : String) : NoReturn
      raise Api::Denied.new(command: command, what: what)
    end

    # Runs *block* with the control channel and maps its failures to the
    # declared errors (details stay in this process's log).
    private def control(& : ::FreeBSD::Unbound::Control -> T) : T forall T
      yield @control
    rescue ex : ::FreeBSD::Unbound::ConnectionError
      STDERR.puts "services/unbound: #{ex.message}"
      raise Api::Unreachable.new
    rescue ex : ::FreeBSD::Unbound::CommandError
      raise Api::CommandFailed.new(command: ex.command, response: ex.response)
    rescue ::FreeBSD::Unbound::InvalidError
      raise Api::Invalid.new(what: "control data")
    end
  end
end
