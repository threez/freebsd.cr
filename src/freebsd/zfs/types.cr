module FreeBSD::ZFS
  # Dataset (and pool) types, as libzfs's `zfs_type_t` bit flags.
  @[Flags]
  enum Kind : Int32
    Filesystem = 1 << 0
    Snapshot   = 1 << 1
    Volume     = 1 << 2
    Pool       = 1 << 3
    Bookmark   = 1 << 4

    # Filesystems, volumes and snapshots (`ZFS_TYPE_DATASET`).
    Dataset = Filesystem | Volume | Snapshot
  end

  # Where a property value comes from (`zprop_source_t`); the SOURCE column
  # of `zfs get`.
  enum Source
    # A read-only statistic (`-`).
    None
    # The built-in default.
    Default
    # Set for the current mount only (`zfs mount -o`).
    Temporary
    # Set on this dataset.
    Local
    # Inherited from an ancestor (see `Property#inherited_from`).
    Inherited
    # Set by `zfs receive`.
    Received

    # :nodoc:
    def self.from_zprop(src : Int32) : Source
      case src
      when 0x02 then Default
      when 0x04 then Temporary
      when 0x08 then Local
      when 0x10 then Inherited
      when 0x20 then Received
      else           None
      end
    end
  end

  # A property value with its source, as `zfs get` shows it.
  record Property, name : String, value : String, source : Source, inherited_from : String? = nil do
    def local? : Bool
      source.local?
    end

    def inherited? : Bool
      source.inherited?
    end

    def default? : Bool
      source.default?
    end

    def to_s(io : IO) : Nil
      io << name << '=' << value
    end
  end

  # Values accepted wherever a property is set. Everything is converted to
  # zfs(8)'s string syntax and parsed by libzfs:
  # `true`/`false` -> `on`/`off`, symbols and numbers -> their text, and
  # strings as-is (`"10G"`, `"lz4"`, `"none"`).
  alias Value = String | Bool | Symbol | Int32 | Int64 | UInt32 | UInt64 | Path

  # Converts a property value to zfs(8) syntax.
  def self.value_string(value : Value) : String
    case value
    when Bool then value ? "on" : "off"
    else           value.to_s
    end
  end

  # Normalizes a Hash / NamedTuple of properties to name/value strings.
  def self.normalize(props : Hash | NamedTuple) : Array({String, String})
    props.map { |key, value| {key.to_s, value_string(value)} }.to_a
  end

  # Static description of a native property from the libzfs catalogue.
  struct PropertyInfo
    enum Type
      # A number (sizes, counts, timestamps; `zfs get -p` prints it raw).
      Number
      # Free-form text (mountpoint, origin, …).
      String
      # One of a fixed set of values (see `#values`).
      Index
    end

    getter name : ::String
    getter type : Type
    # Allowed values as libzfs describes them, e.g.
    # `"on | off | lzjb | gzip | gzip-[1-9] | zle | lz4 | zstd | …"`.
    getter values : ::String?
    # Default value as text (nil for numbers without a text default).
    getter default : ::String?
    # Dataset types the property applies to (`Kind::Pool` for pool props).
    getter kinds : Kind

    def initialize(@name, @type, @values, @default, @kinds, @readonly : Bool,
                   @create_only : Bool, @inheritable : Bool)
    end

    # A statistic that cannot be set (`used`, `creation`, …).
    def readonly? : Bool
      @readonly
    end

    # Can only be set when the dataset is created (`casesensitivity`, …).
    def create_only? : Bool
      @create_only
    end

    # Children inherit it when not set locally.
    def inheritable? : Bool
      @inheritable
    end
  end

  {% if flag?(:freebsd) %}
    # Property id for *name* or nil when it is not a native dataset
    # property (user properties, `userquota@…`, typos).
    # :nodoc:
    def self.prop_id(name : String) : Int32?
      id = with_catalogue { LibZFS.zfs_name_to_prop(name) }
      id < 0 ? nil : id
    end

    # :nodoc:
    def self.info_for(id : Int32) : PropertyInfo
      name = String.new(LibZFS.zfs_prop_to_name(id))
      kinds = Kind::None
      {Kind::Filesystem, Kind::Volume, Kind::Snapshot, Kind::Bookmark}.each do |kind|
        kinds |= kind if LibZFS.zfs_prop_valid_for_type(id, kind.value, 0) != 0
      end
      PropertyInfo.new(
        name: name,
        type: PropertyInfo::Type.new(LibZFS.zfs_prop_get_type(id)),
        values: (ptr = LibZFS.zfs_prop_values(id)).null? ? nil : String.new(ptr),
        default: (ptr = LibZFS.zfs_prop_default_string(id)).null? ? nil : String.new(ptr),
        kinds: kinds,
        readonly: LibZFS.zfs_prop_readonly(id) != 0,
        create_only: LibZFS.zfs_prop_setonce(id) != 0,
        inheritable: LibZFS.zfs_prop_inheritable(id) != 0)
    end

    # :nodoc:
    def self.collect_props(type : Int32) : Array(Int32)
      ids = [] of Int32
      box = Box.box(ids)
      LibZFS.zprop_iter(->(prop : Int32, data : Void*) {
        Box(Array(Int32)).unbox(data) << prop
        LibZFS::ZPROP_CONT
      }, box, 0, 1, type)
      ids
    end
  {% end %}

  # Describes the native dataset property *name*, or nil if there is none
  # (user properties like `"com.example:role"` have no catalogue entry).
  #
  # ```
  # info = FreeBSD::ZFS.describe("compression").not_nil!
  # info.type   # => FreeBSD::ZFS::PropertyInfo::Type::Index
  # info.values # => "on | off | lzjb | gzip | …"
  # ```
  def self.describe(name : String) : PropertyInfo?
    {% if flag?(:freebsd) %}
      with_catalogue { prop_id(name).try { |id| info_for(id) } }
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # All visible native properties that apply to datasets of *kind*, in
  # zfs(8)'s order.
  def self.catalogue(kind : Kind = Kind::Filesystem) : Array(PropertyInfo)
    {% if flag?(:freebsd) %}
      with_catalogue do
        collect_props(kind.value).select { |id| LibZFS.zfs_prop_valid_for_type(id, kind.value, 0) != 0 }.map { |id| info_for(id) }
      end
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # True for a syntactically valid user property name (`module:property`).
  def self.user_property?(name : String) : Bool
    {% if flag?(:freebsd) %}
      with_catalogue { LibZFS.zfs_prop_user(name) != 0 }
    {% else %}
      name.includes?(':')
    {% end %}
  end

  # True when *name* is a valid name for a dataset of *kind* (checked by
  # libzfs, without touching the kernel).
  #
  # ```
  # FreeBSD::ZFS.valid_name?("tank/www")                  # => true
  # FreeBSD::ZFS.valid_name?("tank/www@daily", :snapshot) # => true
  # FreeBSD::ZFS.valid_name?("tank//www")                 # => false
  # ```
  def self.valid_name?(name : String, kind : Kind = Kind::Filesystem) : Bool
    {% if flag?(:freebsd) %}
      return false if name.includes?('\0')
      with_catalogue { LibZFS.zfs_name_valid(name, kind.value) != 0 }
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # Parses a human-readable size the way zfs(8) does (`"10G"`, `"1.5T"`,
  # `"512k"`, `"none"` -> 0). Raises `InvalidError` for bad input.
  def self.parse_size(text : String) : UInt64
    {% if flag?(:freebsd) %}
      return 0_u64 if text == "none"
      value = 0_u64
      ok = with_catalogue { LibZFS.zfs_nicestrtonum(LibZFS::LibzfsHandle.null, text, pointerof(value)) == 0 }
      raise InvalidError.new("zfs_nicestrtonum", "bad size: #{text.inspect}") unless ok
      value
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # Formats a byte count the way `zfs list` does (`"1.50G"`, `"512K"`).
  def self.format_size(bytes : Int) : String
    {% if flag?(:freebsd) %}
      buf = uninitialized LibC::Char[32]
      LibZutil.zfs_nicenum(bytes.to_u64, buf.to_unsafe, buf.size)
      String.new(buf.to_unsafe)
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end
end
