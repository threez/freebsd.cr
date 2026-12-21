require "socket"

module FreeBSD::Audit::Trail
  # BSM token identifiers (<bsm/audit_record.h>).
  module TokenID
    OTHER_FILE32 = 0x11_u8
    TRAILER      = 0x13_u8
    HEADER32     = 0x14_u8
    HEADER32_EX  = 0x15_u8
    DATA         = 0x21_u8
    IPC          = 0x22_u8
    PATH         = 0x23_u8
    SUBJECT32    = 0x24_u8
    PROCESS32    = 0x26_u8
    RETURN32     = 0x27_u8
    TEXT         = 0x28_u8
    OPAQUE       = 0x29_u8
    IN_ADDR      = 0x2a_u8
    IP           = 0x2b_u8
    IPORT        = 0x2c_u8
    ARG32        = 0x2d_u8
    SOCKET       = 0x2e_u8
    SEQ          = 0x2f_u8
    ATTR         = 0x31_u8
    IPC_PERM     = 0x32_u8
    UPRIV        = 0x39_u8
    NEWGROUPS    = 0x3b_u8
    EXEC_ARGS    = 0x3c_u8
    EXEC_ENV     = 0x3d_u8
    ATTR32       = 0x3e_u8
    EXIT         = 0x52_u8
    ZONENAME     = 0x60_u8
    ARG64        = 0x71_u8
    RETURN64     = 0x72_u8
    ATTR64       = 0x73_u8
    HEADER64     = 0x74_u8
    SUBJECT64    = 0x75_u8
    PROCESS64    = 0x77_u8
    HEADER64_EX  = 0x79_u8
    SUBJECT32_EX = 0x7a_u8
    PROCESS32_EX = 0x7b_u8
    SUBJECT64_EX = 0x7c_u8
    PROCESS64_EX = 0x7d_u8
    IN_ADDR_EX   = 0x7e_u8
    SOCKET_EX    = 0x7f_u8
    SOCKINET32   = 0x80_u8
    SOCKINET128  = 0x81_u8
    SOCKUNIX     = 0x82_u8
    RIGHTS       = 0x83_u8

    HEADERS = {HEADER32, HEADER32_EX, HEADER64, HEADER64_EX}
  end

  # A record or token that does not decode (truncated, bad size, unknown
  # header).
  class ParseError < FreeBSD::Audit::Error; end

  # One token of a BSM record. Every token has its `id` and prints like
  # praudit(1) (`to_s`).
  abstract struct Token
    getter id : UInt8

    def initialize(@id : UInt8)
    end

    # The praudit(1) name of the token ("header", "subject", "path", …).
    abstract def name : String

    # The token's fields as praudit(1) prints them after the name.
    abstract def fields : Array(String)

    def to_s(io : IO) : Nil
      io << name
      fields.each { |field| io << ',' << field }
    end
  end

  # The record header: event, modifier and time (`header32`/`header64`,
  # optionally with the host's address).
  struct Header < Token
    getter size : UInt32
    getter version : UInt8
    getter event : UInt16
    getter modifier : UInt16
    getter time : Time
    getter address : String?

    def initialize(id, @size, @version, @event, @modifier, @time, @address = nil)
      super(id)
    end

    def name : String
      "header"
    end

    def fields : Array(String)
      list = [@size.to_s, @version.to_s, FreeBSD::Audit.event_label(@event), @modifier.to_s]
      @address.try { |address| list << address }
      list << Trail.format_time(@time)
      list
    end
  end

  # Ends a record, repeating its size.
  struct Trailer < Token
    getter size : UInt32

    def initialize(id, @size)
      super(id)
    end

    def name : String
      "trailer"
    end

    def fields : Array(String)
      [@size.to_s]
    end
  end

  # Who did it (`subject`) or the process acted upon (`process`): audit
  # user, effective and real user/group, pid, session and terminal.
  struct Subject < Token
    getter auid : UInt32
    getter euid : UInt32
    getter egid : UInt32
    getter ruid : UInt32
    getter rgid : UInt32
    getter pid : Int32
    getter session : UInt32
    getter terminal_port : UInt64
    getter terminal_address : String

    def initialize(id, @auid, @euid, @egid, @ruid, @rgid, @pid, @session, @terminal_port, @terminal_address)
      super(id)
    end

    # True for a `process` token (the target), false for `subject`.
    def process? : Bool
      @id.in?(TokenID::PROCESS32, TokenID::PROCESS64, TokenID::PROCESS32_EX, TokenID::PROCESS64_EX)
    end

    # True when the process is not in an audit session (`auid` -1).
    def unattributed? : Bool
      @auid == UInt32::MAX
    end

    # True for the `_ex` forms (IPv6-capable terminal address).
    def extended? : Bool
      @id.in?(TokenID::SUBJECT32_EX, TokenID::PROCESS32_EX, TokenID::SUBJECT64_EX, TokenID::PROCESS64_EX)
    end

    def name : String
      (process? ? "process" : "subject") + (extended? ? "_ex" : "")
    end

    def fields : Array(String)
      [unattributed? ? "-1" : @auid.to_s, @euid.to_s, @egid.to_s, @ruid.to_s, @rgid.to_s,
       @pid.to_s, @session.to_s, @terminal_port.to_s, @terminal_address]
    end
  end

  # A path name (`path`).
  struct PathToken < Token
    getter path : String

    def initialize(id, @path)
      super(id)
    end

    def name : String
      "path"
    end

    def fields : Array(String)
      [@path]
    end
  end

  # Free text (`text`).
  struct Text < Token
    getter text : String

    def initialize(id, @text)
      super(id)
    end

    def name : String
      "text"
    end

    def fields : Array(String)
      [@text]
    end
  end

  # The jail the event happened in (BSM's `zonename`; FreeBSD writes the
  # jail name).
  struct ZoneName < Token
    getter zone : String

    def initialize(id, @zone)
      super(id)
    end

    def name : String
      "zone"
    end

    def fields : Array(String)
      [@zone]
    end
  end

  # A file's attributes (`attribute`): mode, owner, file system, inode and
  # device.
  struct Attribute < Token
    getter mode : UInt32
    getter uid : UInt32
    getter gid : UInt32
    getter fsid : UInt32
    getter node : UInt64
    getter device : UInt64

    def initialize(id, @mode, @uid, @gid, @fsid, @node, @device)
      super(id)
    end

    def name : String
      "attribute"
    end

    def fields : Array(String)
      [@mode.to_s(8), @uid.to_s, @gid.to_s, @fsid.to_s, @node.to_s, @device.to_s]
    end
  end

  # A system call argument (`argument`): position, value and name.
  struct Argument < Token
    getter number : UInt8
    getter value : UInt64
    getter text : String

    def initialize(id, @number, @value, @text)
      super(id)
    end

    def name : String
      "argument"
    end

    def fields : Array(String)
      [@number.to_s, "0x#{@value.to_s(16)}", @text]
    end
  end

  # The outcome (`return`): the BSM error number (0 for success) and the
  # return value.
  struct Return < Token
    getter status : UInt8
    getter value : UInt64

    def initialize(id, @status, @value)
      super(id)
    end

    def success? : Bool
      @status.zero?
    end

    # The local `Errno` for a failure (BSM error numbers differ from
    # FreeBSD's for some errors), nil on success.
    def error : Errno?
      return if success?
      {% if flag?(:freebsd) || flag?(:dragonfly) %}
        local = 0
        LibBsm.au_bsm_to_errno(@status, pointerof(local)) == 0 ? Errno.new(local) : Errno.new(@status.to_i)
      {% else %}
        Errno.new(@status.to_i)
      {% end %}
    end

    def name : String
      "return"
    end

    def fields : Array(String)
      [success? ? "success" : "failure : #{error.try(&.message) || @status}", @value.to_s]
    end
  end

  # The arguments (`exec arg`) or environment (`exec env`) of an execve.
  struct ExecStrings < Token
    getter strings : Array(String)

    def initialize(id, @strings)
      super(id)
    end

    def environment? : Bool
      @id == TokenID::EXEC_ENV
    end

    def name : String
      environment? ? "exec env" : "exec arg"
    end

    def fields : Array(String)
      @strings
    end
  end

  # An IP address (`ip addr`, `ip addr ex`).
  struct InAddr < Token
    getter address : String

    def initialize(id, @address)
      super(id)
    end

    def name : String
      @id == TokenID::IN_ADDR_EX ? "ip addr ex" : "ip addr"
    end

    def fields : Array(String)
      [@address]
    end
  end

  # A port (`ip port`).
  struct IPort < Token
    getter port : UInt16

    def initialize(id, @port)
      super(id)
    end

    def name : String
      "ip port"
    end

    def fields : Array(String)
      ["0x#{@port.to_s(16)}"]
    end
  end

  # A socket: domain and type with local and remote addresses
  # (`socket-inet`, `socket-inet6`, `socket-unix`, extended `socket`).
  struct SocketToken < Token
    # The local `AF_*` / `SOCK_*` values (BSM numbers are converted).
    getter domain : Int32
    getter type : Int32
    getter local : ::Socket::IPAddress?
    getter remote : ::Socket::IPAddress?
    getter path : String?

    def initialize(id, @domain, @type, @local = nil, @remote = nil, @path = nil)
      super(id)
    end

    def name : String
      case @id
      when TokenID::SOCKINET32  then "socket-inet"
      when TokenID::SOCKINET128 then "socket-inet6"
      when TokenID::SOCKUNIX    then "socket-unix"
      else                           "socket"
      end
    end

    def fields : Array(String)
      list = [@domain.to_s]
      list << @type.to_s if @id.in?(TokenID::SOCKET_EX, TokenID::SOCKET)
      @local.try { |address| list << address.port.to_s << address.address }
      @remote.try { |address| list << address.port.to_s << address.address }
      @path.try { |value| list << value }
      list
    end
  end

  # A sequence number (`sequence`).
  struct Sequence < Token
    getter number : UInt32

    def initialize(id, @number)
      super(id)
    end

    def name : String
      "sequence"
    end

    def fields : Array(String)
      [@number.to_s]
    end
  end

  # A process exit (`exit`): status and return value.
  struct Exit < Token
    getter status : Int32
    getter value : Int32

    def initialize(id, @status, @value)
      super(id)
    end

    def name : String
      "exit"
    end

    def fields : Array(String)
      [@status.to_s, @value.to_s]
    end
  end

  # Supplementary groups (`group`).
  struct Groups < Token
    getter groups : Array(UInt32)

    def initialize(id, @groups)
      super(id)
    end

    def name : String
      "group"
    end

    def fields : Array(String)
      @groups.map(&.to_s)
    end
  end

  # An IPC object (`IPC`): type and id.
  struct IPCToken < Token
    getter type : UInt8
    getter ipc_id : Int32

    def initialize(id, @type, @ipc_id)
      super(id)
    end

    def name : String
      "IPC"
    end

    def fields : Array(String)
      [@type.to_s, @ipc_id.to_s]
    end
  end

  # Capability rights (`rights`), as the two `cap_rights_t` words.
  struct Rights < Token
    getter words : {UInt64, UInt64}

    def initialize(id, @words)
      super(id)
    end

    def name : String
      "rights"
    end

    def fields : Array(String)
      ["0x%016x" % @words[0], "0x%016x" % @words[1]]
    end
  end

  # A use of privilege (`use of privilege`): success and the privilege.
  struct Privilege < Token
    getter? success : Bool
    getter privilege : String

    def initialize(id, @success, @privilege)
      super(id)
    end

    def name : String
      "use of privilege"
    end

    def fields : Array(String)
      [@success ? "successful use of priv" : "failed use of priv", @privilege]
    end
  end

  # A file token (`file`), written by auditd(8) at the start and end of a
  # trail file.
  struct FileToken < Token
    getter time : Time
    getter path : String

    def initialize(id, @time, @path)
      super(id)
    end

    def name : String
      "file"
    end

    def fields : Array(String)
      [Trail.format_time(@time), @path]
    end
  end

  # Raw bytes (`opaque`, `data`, `ip` header, `IPC perm`, or a token this
  # parser does not know, which ends decoding of the record).
  struct Opaque < Token
    getter data : Bytes

    def initialize(id, @data)
      super(id)
    end

    def known? : Bool
      @id.in?(TokenID::OPAQUE, TokenID::DATA, TokenID::IP, TokenID::IPC_PERM)
    end

    def name : String
      case @id
      when TokenID::OPAQUE   then "opaque"
      when TokenID::DATA     then "data"
      when TokenID::IP       then "ip"
      when TokenID::IPC_PERM then "IPC perm"
      else                        "unknown 0x#{@id.to_s(16)}"
      end
    end

    def fields : Array(String)
      hex = "0x" + @data.hexstring
      @id == TokenID::OPAQUE ? [@data.size.to_s, hex] : [hex]
    end
  end

  # :nodoc:
  def self.format_time(time : Time) : String
    local = time.to_local
    "#{local.to_s("%a %b %e %T %Y")}, + #{local.millisecond} msec"
  end

  # :nodoc:
  # Decodes tokens from big-endian BSM bytes.
  struct Decoder
    getter offset : Int32 = 0

    def initialize(@bytes : Bytes)
    end

    def remaining : Int32
      @bytes.size - @offset
    end

    def done? : Bool
      @offset >= @bytes.size
    end

    def token : Token
      start = @offset
      id = u8
      decode(id)
    rescue IndexError
      raise ParseError.new("truncated BSM token at byte #{start}")
    rescue ex : OverflowError | ArgumentError
      raise ParseError.new("malformed BSM token at byte #{start}: #{ex.message}")
    end

    private def decode(id : UInt8) : Token
      process_token(id) || value_token(id) || network_token(id) || raw_token(id)
    end

    # Headers, subjects and other "who/when" tokens.
    private def process_token(id : UInt8) : Token?
      case id
      when TokenID::HEADER32, TokenID::HEADER32_EX, TokenID::HEADER64, TokenID::HEADER64_EX
        header(id)
      when TokenID::TRAILER
        u16 # magic
        Trailer.new(id, u32)
      when TokenID::SUBJECT32, TokenID::PROCESS32, TokenID::SUBJECT64, TokenID::PROCESS64,
           TokenID::SUBJECT32_EX, TokenID::PROCESS32_EX, TokenID::SUBJECT64_EX, TokenID::PROCESS64_EX
        subject(id)
      when TokenID::EXEC_ARGS, TokenID::EXEC_ENV
        # Every string takes at least its NUL byte, so a count above the
        # bytes left cannot be valid; refuse it before allocating anything.
        count = bounded_count(u32, 1)
        strings = Array(String).new(count)
        count.times { strings << c_string }
        ExecStrings.new(id, strings)
      when TokenID::EXIT then Exit.new(id, u32.to_i32!, u32.to_i32!)
      when TokenID::NEWGROUPS
        count = bounded_count(u16.to_u32, 4)
        groups = Array(UInt32).new(count)
        count.times { groups << u32 }
        Groups.new(id, groups)
      when TokenID::OTHER_FILE32 then file_token(id)
      when TokenID::SEQ          then Sequence.new(id, u32)
      when TokenID::RIGHTS       then Rights.new(id, {u64, u64})
      when TokenID::UPRIV        then Privilege.new(id, u8 != 0, counted_string)
      when TokenID::IPC          then IPCToken.new(id, u8, u32.to_i32!)
      end
    end

    # Paths, text, attributes, arguments and results.
    private def value_token(id : UInt8) : Token?
      case id
      when TokenID::PATH     then PathToken.new(id, counted_string)
      when TokenID::TEXT     then Text.new(id, counted_string)
      when TokenID::ZONENAME then ZoneName.new(id, counted_string)
      when TokenID::ATTR, TokenID::ATTR32, TokenID::ATTR64
        Attribute.new(id, u32, u32, u32, u32, u64, id == TokenID::ATTR64 ? u64 : u32.to_u64)
      when TokenID::ARG32, TokenID::ARG64
        number = u8
        value = id == TokenID::ARG64 ? u64 : u32.to_u64
        Argument.new(id, number, value, counted_string)
      when TokenID::RETURN32, TokenID::RETURN64
        status = u8
        Return.new(id, status, id == TokenID::RETURN64 ? u64 : u32.to_u64)
      end
    end

    private def network_token(id : UInt8) : Token?
      case id
      when TokenID::IN_ADDR    then InAddr.new(id, ip(4))
      when TokenID::IN_ADDR_EX then InAddr.new(id, ip(length(u32)))
      when TokenID::IPORT      then IPort.new(id, u16)
      when TokenID::SOCKET_EX, TokenID::SOCKET, TokenID::SOCKINET32, TokenID::SOCKINET128, TokenID::SOCKUNIX
        socket(id)
      end
    end

    private def raw_token(id : UInt8) : Token
      case id
      when TokenID::OPAQUE then Opaque.new(id, take(u16.to_i).dup)
      when TokenID::DATA
        u8 # how to print
        unit = u8
        count = u8
        size = {0 => 1, 1 => 2, 2 => 4, 3 => 8}[unit.to_i]? || raise ParseError.new("bad data token unit #{unit}")
        Opaque.new(id, take(size * count.to_i).dup)
      when TokenID::IP       then Opaque.new(id, take(20).dup)
      when TokenID::IPC_PERM then Opaque.new(id, take(28).dup)
      else
        # Unknown size: keep the rest of the record.
        Opaque.new(id, take(remaining).dup)
      end
    end

    private def header(id : UInt8) : Header
      size = u32
      version = u8
      event = u16
      modifier = u16
      address = nil
      if id.in?(TokenID::HEADER32_EX, TokenID::HEADER64_EX)
        address = ip(length(u32))
      end
      wide = id.in?(TokenID::HEADER64, TokenID::HEADER64_EX)
      seconds = wide ? u64 : u32.to_u64
      millis = wide ? u64 : u32.to_u64
      Header.new(id, size, version, event, modifier, time(seconds, millis), address)
    end

    private def subject(id : UInt8) : Subject
      auid, euid, egid, ruid, rgid = u32, u32, u32, u32, u32
      pid = u32.to_i32!
      session = u32
      wide = id.in?(TokenID::SUBJECT64, TokenID::PROCESS64, TokenID::SUBJECT64_EX, TokenID::PROCESS64_EX)
      port = wide ? u64 : u32.to_u64
      address =
        if id.in?(TokenID::SUBJECT32_EX, TokenID::PROCESS32_EX, TokenID::SUBJECT64_EX, TokenID::PROCESS64_EX)
          ip(length(u32))
        else
          # The in_addr as stored (network order), as praudit reads it.
          ip(4)
        end
      Subject.new(id, auid, euid, egid, ruid, rgid, pid, session, port, address)
    end

    private def socket(id : UInt8) : SocketToken
      case id
      when TokenID::SOCKET_EX
        domain = Trail.local_domain(u16)
        type = Trail.local_socket_type(u16)
        size = u16.to_i
        local = endpoint(size)
        remote = endpoint(size)
        SocketToken.new(id, domain, type, local, remote)
      when TokenID::SOCKET
        type = Trail.local_socket_type(u16)
        local = endpoint(4)
        remote = endpoint(4)
        SocketToken.new(id, 2, type, local, remote)
      when TokenID::SOCKINET32, TokenID::SOCKINET128
        family = u16.to_i
        port = u16
        # The IPv6 form stores the network-order port with ADD_U_INT16,
        # which swaps it on little-endian hosts; undo that.
        port = port.byte_swap if id == TokenID::SOCKINET128 && IO::ByteFormat::SystemEndian == IO::ByteFormat::LittleEndian
        address = ip(id == TokenID::SOCKINET32 ? 4 : 16)
        SocketToken.new(id, family, 0, ::Socket::IPAddress.new(address, port.to_i))
      else
        family = u16.to_i
        SocketToken.new(id, family, 0, path: c_string)
      end
    end

    private def endpoint(size : Int32) : ::Socket::IPAddress?
      port = u16
      address = ip(size)
      ::Socket::IPAddress.new(address, port.to_i)
    rescue ::Socket::Error
      nil
    end

    private def file_token(id : UInt8) : FileToken
      seconds = u32.to_u64
      millis = u32.to_u64
      FileToken.new(id, time(seconds, millis), counted_string)
    end

    # Latest second `Time` can represent (9999-12-31T23:59:59Z).
    MAX_SECONDS = 253_402_300_799_u64

    # A time from untrusted seconds and milliseconds; out-of-range values
    # raise `ParseError` instead of `OverflowError`/`ArgumentError`.
    private def time(seconds : UInt64, millis : UInt64) : Time
      if seconds > MAX_SECONDS || millis > 999_999_999_u64
        raise ParseError.new("time out of range (#{seconds} s, #{millis} ms) at byte #{@offset}")
      end
      Time.unix(seconds.to_i64) + millis.to_i64.milliseconds
    end

    # An untrusted length that must fit an `Int32` (address sizes).
    private def length(value : UInt32) : Int32
      raise ParseError.new("bad length #{value} at byte #{@offset}") if value > Int32::MAX
      value.to_i32
    end

    # An untrusted element count: each element takes at least *min_size*
    # bytes, so more elements than the remaining bytes allow is malformed.
    private def bounded_count(count : UInt32, min_size : Int32) : Int32
      if count.to_u64 * min_size > remaining
        raise ParseError.new("count #{count} exceeds the #{remaining} bytes left at byte #{@offset}")
      end
      count.to_i32
    end

    private def ip(size : Int32) : String
      raise ParseError.new("bad address length #{size}") unless size == 4 || size == 16
      ip_string(take(size))
    end

    private def ip_string(bytes : Bytes) : String
      if bytes.size == 4
        bytes.join('.')
      else
        groups = (0...8).map { |index| ((bytes[index * 2].to_u16 << 8) | bytes[index * 2 + 1]) }
        ::Socket::IPAddress.new(groups.map(&.to_s(16)).join(':'), 0).address
      end
    end

    # A 2-byte length followed by that many bytes, NUL included.
    private def counted_string : String
      size = u16.to_i
      bytes = take(size)
      length = bytes.index(0_u8) || bytes.size
      String.new(bytes[0, length])
    end

    private def c_string : String
      rest = @bytes[@offset..]
      length = rest.index(0_u8) || raise ParseError.new("unterminated string at byte #{@offset}")
      value = String.new(rest[0, length])
      @offset += length + 1
      value
    end

    private def take(size : Int32) : Bytes
      raise ParseError.new("truncated BSM token at byte #{@offset}") if size < 0 || size > remaining
      slice = @bytes[@offset, size]
      @offset += size
      slice
    end

    private def u8 : UInt8
      take(1)[0]
    end

    private def u16 : UInt16
      IO::ByteFormat::BigEndian.decode(UInt16, take(2))
    end

    private def u32 : UInt32
      IO::ByteFormat::BigEndian.decode(UInt32, take(4))
    end

    private def u64 : UInt64
      IO::ByteFormat::BigEndian.decode(UInt64, take(8))
    end
  end

  # :nodoc:
  def self.local_domain(bsm : UInt16) : Int32
    {% if flag?(:freebsd) || flag?(:dragonfly) %}
      local = 0
      LibBsm.au_bsm_to_domain(bsm, pointerof(local)) == 0 ? local : bsm.to_i
    {% else %}
      bsm.to_i
    {% end %}
  end

  # :nodoc:
  def self.local_socket_type(bsm : UInt16) : Int32
    {% if flag?(:freebsd) || flag?(:dragonfly) %}
      local = 0
      LibBsm.au_bsm_to_socket_type(bsm, pointerof(local)) == 0 ? local : bsm.to_i
    {% else %}
      bsm.to_i
    {% end %}
  end
end
