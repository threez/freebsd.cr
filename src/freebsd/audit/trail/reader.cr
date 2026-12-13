module FreeBSD::Audit::Trail
  # Which records to keep, for `Trail.each_record`, `Reader#each` and
  # `Pipe#each`. Every given condition must hold.
  #
  # ```
  # filter = FreeBSD::Audit::Trail::Filter.new(classes: ["ex"], euid: 0_u32, jail: "web")
  # ```
  struct Filter
    getter events : Array(UInt16)?
    getter classes : Array(String)?
    getter auid : UInt32?
    getter euid : UInt32?
    getter ruid : UInt32?
    getter pid : Int32?
    getter jail : String?
    getter success : Bool?
    getter since : Time?
    getter until : Time?

    # `events` takes numbers or names (`"AUE_execve"`, `"execve"`);
    # `jail: ""` keeps host events only.
    def initialize(events : Enumerable(Int | String)? = nil, @classes : Array(String)? = nil,
                   @auid : UInt32? = nil, @euid : UInt32? = nil, @ruid : UInt32? = nil,
                   @pid : Int32? = nil, @jail : String? = nil, @success : Bool? = nil,
                   @since : Time? = nil, @until : Time? = nil)
      @events = events.try &.map { |event| Filter.event_number(event) }.to_a
    end

    # :nodoc:
    def self.event_number(event : Int) : UInt16
      event.to_u16
    end

    def self.event_number(event : String) : UInt16
      FreeBSD::Audit.event_info?(event).try(&.number) ||
        event.to_u16? || raise InvalidArgumentError.new("unknown audit event #{event.inspect}")
    end

    def empty? : Bool
      {@events, @classes, @auid, @euid, @ruid, @pid, @jail, @success, @since, @until}.all?(Nil)
    end

    def matches?(record : Record) : Bool
      matches_event?(record) && matches_subject?(record)
    end

    private def matches_event?(record : Record) : Bool
      @events.try { |list| return false unless list.includes?(record.event) }
      @classes.try { |list| return false if (list & record.classes).empty? }
      @since.try { |time| return false if record.time < time }
      @until.try { |time| return false if record.time > time }
      @success.try { |value| return false unless record.success? == value }
      @jail.try { |name| return false unless (record.jail || "") == name }
      true
    end

    private def matches_subject?(record : Record) : Bool
      wanted = {@auid, @euid, @ruid, @pid}
      return true if wanted.all?(Nil)
      subject = record.subject || return false
      actual = {subject.auid, subject.euid, subject.ruid, subject.pid}
      wanted.to_a.zip(actual.to_a).all? { |want, have| want.nil? || want == have }
    end
  end

  # Reads BSM records from any IO: a trail file, a pipe from
  # `auditreduce(1)`, standard input or `/dev/auditpipe` (see `Pipe`).
  # Reading blocks only the calling fiber when the IO is non-blocking.
  class Reader
    include Enumerable(Record)

    # The file tokens auditd(8) writes at the start and end of a trail.
    getter file_tokens = [] of FileToken

    def initialize(@io : IO)
    end

    # The next record, or nil at the end.
    def next_record : Record?
      loop do
        id = @io.read_byte || return
        case id
        when TokenID::HEADER32, TokenID::HEADER32_EX, TokenID::HEADER64, TokenID::HEADER64_EX
          size_bytes = read(4)
          size = IO::ByteFormat::BigEndian.decode(UInt32, size_bytes)
          raise ParseError.new("bad record size #{size}") if size < 18 || size > 64 * 1024 * 1024
          bytes = Bytes.new(size)
          bytes[0] = id
          size_bytes.copy_to(bytes + 1)
          @io.read_fully(bytes + 5)
          return Record.parse(bytes)
        when TokenID::OTHER_FILE32
          head = read(10) # seconds, milliseconds, name length
          name = read(IO::ByteFormat::BigEndian.decode(UInt16, head[8, 2]).to_i)
          token = Decoder.new(Bytes[id] + head + name).token
          @file_tokens << token.as(FileToken)
        else
          raise ParseError.new("expected a BSM header, got token 0x#{id.to_s(16)}")
        end
      end
    rescue IO::EOFError
      raise ParseError.new("truncated BSM record")
    end

    def each(& : Record ->) : Nil
      while record = next_record
        yield record
      end
    end

    def each(filter : Filter, & : Record ->) : Nil
      each { |record| yield record if filter.matches?(record) }
    end

    private def read(size : Int32) : Bytes
      bytes = Bytes.new(size)
      @io.read_fully(bytes)
      bytes
    end
  end

  # Where auditd(8) keeps trails by default.
  DIRECTORY = "/var/audit"

  # Parses records from bytes (a whole trail file, or records captured
  # elsewhere).
  def self.parse(bytes : Bytes) : Array(Record)
    Reader.new(IO::Memory.new(bytes, false)).to_a
  end

  # Opens a trail file (`/var/audit/20261213...`, or `current`) and yields
  # its reader.
  def self.open(path : String | ::Path, & : Reader -> T) : T forall T
    File.open(path, "r") { |file| yield Reader.new(file) }
  end

  # Yields each record of a trail file, optionally filtered.
  def self.each_record(path : String | ::Path, filter : Filter? = nil, & : Record ->) : Nil
    open(path) do |reader|
      filter ? reader.each(filter) { |record| yield record } : reader.each { |record| yield record }
    end
  end

  def self.records(path : String | ::Path, filter : Filter? = nil) : Array(Record)
    list = [] of Record
    each_record(path, filter) { |record| list << record }
    list
  end

  # The trail files of `directory`, oldest first: finished trails
  # (`start.end`) and the one being written (`start.not_terminated`).
  def self.files(directory : String | ::Path = DIRECTORY) : Array(String)
    Dir.children(directory.to_s)
      .select { |name| name =~ /\A\d{14}\.(\d{14}|not_terminated|crash_recovery)\z/ }
      .sort!
      .map { |name| File.join(directory.to_s, name) }
  end

  # The trail auditd(8) is writing (the target of `current`), if any.
  def self.current(directory : String | ::Path = DIRECTORY) : String?
    link = File.join(directory.to_s, "current")
    File.symlink?(link) ? File.realpath(link) : nil
  rescue File::Error
    nil
  end
end
