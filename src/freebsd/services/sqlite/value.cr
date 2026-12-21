require "../../nvlist"

module FreeBSD::Services::Sqlite
  # A SQLite value as it crosses the wire: NULL, INTEGER (`Int64`), REAL,
  # TEXT or BLOB.
  alias Value = (Int64 | Float64 | String | Bytes)?

  # Most values (parameters, or columns of a row) one nvlist carries. A frame
  # is at most 1 MiB, so the real bound is lower; this keeps a hostile count
  # from reaching the allocator.
  MAX_VALUES = 4096

  # :nodoc:
  # Wire encoding of a list of values: the binary `t` holds one type tag per
  # value, `v<i>` the value itself (nvlist number for integers and for the
  # bits of a real, string, binary). libnv has neither empty binaries nor
  # strings with a NUL byte, so those get their own tags.
  module ValueCodec
    TAG_NULL       = 0_u8
    TAG_INTEGER    = 1_u8
    TAG_REAL       = 2_u8
    TAG_TEXT       = 3_u8
    TAG_BLOB       = 4_u8
    TAG_TEXT_BIN   = 5_u8 # text containing a NUL byte, sent as binary
    TAG_EMPTY_BLOB = 6_u8

    def self.put(builder : ::FreeBSD::NVList::Builder, values : Array(Value)) : Nil
      raise ArgumentError.new("too many values") if values.size > MAX_VALUES
      return if values.empty?
      tags = Bytes.new(values.size)
      values.each_with_index do |value, i|
        key = "v#{i}"
        case value
        in Nil
          tags[i] = TAG_NULL
        in Int64
          tags[i] = TAG_INTEGER
          builder.number(key, value.to_u64!)
        in Float64
          tags[i] = TAG_REAL
          builder.number(key, value.unsafe_as(UInt64))
        in String
          if value.includes?('\0')
            tags[i] = TAG_TEXT_BIN
            builder.binary(key, value.to_slice)
          else
            tags[i] = TAG_TEXT
            builder.string(key, value)
          end
        in Bytes
          if value.empty?
            tags[i] = TAG_EMPTY_BLOB
          else
            tags[i] = TAG_BLOB
            builder.binary(key, value)
          end
        end
      end
      builder.binary("t", tags)
    end

    def self.get(pull : ::FreeBSD::NVList::PullParser) : Array(Value)
      tags = pull.read_binary?("t")
      values = [] of Value
      return values unless tags
      raise ArgumentError.new("too many values") if tags.size > MAX_VALUES
      tags.each_with_index do |tag, i|
        key = "v#{i}"
        values << case tag
        when TAG_NULL       then nil
        when TAG_INTEGER    then pull.read_number(key).to_i64!
        when TAG_REAL       then pull.read_number(key).unsafe_as(Float64)
        when TAG_TEXT       then pull.read_string(key)
        when TAG_BLOB       then pull.read_binary(key)
        when TAG_TEXT_BIN   then String.new(pull.read_binary(key))
        when TAG_EMPTY_BLOB then Bytes.empty
        else
          raise ArgumentError.new("unknown value tag #{tag}")
        end
      end
      values
    end

    # Approximate bytes `value` takes in a reply frame.
    def self.size_of(value : Value) : Int32
      case value
      in Nil     then 32
      in Int64   then 40
      in Float64 then 40
      in String  then 40 + value.bytesize
      in Bytes   then 40 + value.size
      end
    end
  end

  # Bind parameters of a statement: positional, or named (`:name`, `@name`,
  # `$name`; a name given without the prefix means `:name`).
  class Params
    getter values : Array(Value)
    # Parallel to `values`; `nil` for positional parameters.
    getter names : Array(String)?

    def initialize(@values : Array(Value) = [] of Value, @names : Array(String)? = nil)
      if (n = @names) && n.size != @values.size
        raise ArgumentError.new("names and values differ in size")
      end
    end

    def self.none : Params
      new
    end

    # Positional parameters; anything but NULL, integers, floats, strings and
    # `Bytes` is refused. Narrow integers and `Bool` are converted.
    def self.of(*args) : Params
      values = [] of Value
      args.each { |arg| values << Params.coerce(arg) }
      new(values)
    end

    def self.positional(values : Enumerable) : Params
      list = [] of Value
      values.each { |arg| list << Params.coerce(arg) }
      new(list)
    end

    # Named parameters from a hash or named tuple.
    def self.named(pairs : Hash | NamedTuple) : Params
      keys = [] of String
      vals = [] of Value
      pairs.each do |key, value|
        keys << key.to_s
        vals << Params.coerce(value)
      end
      new(vals, keys)
    end

    def self.coerce(value) : Value
      case value
      when Nil    then nil
      when Bool   then value ? 1_i64 : 0_i64
      when Int    then value.to_i64
      when Float  then value.to_f64
      when String then value
      when Bytes  then value
      when Symbol then value.to_s
      else
        raise ArgumentError.new("unsupported SQLite value #{value.class}")
      end
    end

    def size : Int32
      @values.size
    end

    def initialize(pull : ::FreeBSD::NVList::PullParser)
      @values = ValueCodec.get(pull)
      names = pull.read_string_array?("names")
      raise ArgumentError.new("names and values differ in size") if names && names.size != @values.size
      @names = names
    end

    def to_nvlist(builder : ::FreeBSD::NVList::Builder, key : String) : Nil
      builder.nvlist(key) do |child|
        ValueCodec.put(child, @values)
        if (n = @names) && !n.empty?
          child.string_array("names", n)
        end
      end
    end
  end

  # What a statement returned: column names, rows (each an array of values
  # in column order), whether more rows exist than were sent, and for writes
  # the number of changed rows and the last inserted rowid.
  class Result
    getter columns : Array(String)
    getter rows : Array(Array(Value))
    # True when the reply was cut at the row or byte cap (or a cursor has
    # rows left).
    getter more : Bool # ameba:disable Naming/QueryBoolMethods
    getter changes : Int64
    getter last_insert_rowid : Int64

    def initialize(@columns : Array(String) = [] of String,
                   @rows : Array(Array(Value)) = [] of Array(Value),
                   @more : Bool = false, @changes : Int64 = 0_i64,
                   @last_insert_rowid : Int64 = 0_i64)
    end

    def initialize(pull : ::FreeBSD::NVList::PullParser)
      @columns = pull.read_string_array?("cols") || [] of String
      @rows = [] of Array(Value)
      pull.read_nvlist_array?("rows").try &.each { |row| @rows << ValueCodec.get(row) }
      @more = pull.read_bool("more")
      @changes = pull.read_number("changes").to_i64!
      @last_insert_rowid = pull.read_number("rowid").to_i64!
    end

    def to_nvlist(builder : ::FreeBSD::NVList::Builder, key : String) : Nil
      builder.nvlist(key) do |child|
        child.string_array("cols", @columns) unless @columns.empty?
        child.nvlist_array("rows", @rows) { |row, values| ValueCodec.put(row, values) } unless @rows.empty?
        child.bool("more", @more)
        child.number("changes", @changes.to_u64!)
        child.number("rowid", @last_insert_rowid.to_u64!)
      end
    end
  end

  # Frame counts of a WAL checkpoint (`sqlite3_wal_checkpoint_v2`): `busy` is
  # true when the checkpoint could not complete because of a reader or writer,
  # `log` the frames in the WAL file, `checkpointed` the frames moved to the
  # database.
  record Checkpoint, busy : Bool, log : Int64, checkpointed : Int64 do
    include ::FreeBSD::NVList::Serializable
  end
end
