require "./api"

module FreeBSD::Services::Zfs
  # What the service is allowed to do: the operations, the dataset prefix,
  # the size and count limits, and the pure validation of everything a
  # client sends (names, snapshot names, sizes). No libzfs, no I/O: unit
  # tested anywhere. Every check raises one of the declared `Api` errors, so
  # the Server can let it travel to the client unchanged.
  #
  # The default `Policy.new` allows nothing: no prefix, no operations, size
  # and dataset limits of zero.
  class Policy
    enum Op
      CreateTemplate
      Clone
      Snapshot
      RollbackBlockers
      Grow
      Destroy
      List
      Dependents
      Rollback
      Promote
      DeferredDestroy
      CloneSnapshot
      Snapshots
      Usage
      Adopt
    end

    # The operations of the first release; the default for a service that
    # does not need more.
    ALL_OPERATIONS = [Op::CreateTemplate, Op::Clone, Op::Snapshot, Op::RollbackBlockers,
                      Op::Grow, Op::Destroy, Op::List, Op::Dependents]
    # What a VM manager with snapshots adds: rollback, promote, deferred
    # destroy, clone from any snapshot, snapshot listing, usage. (`Adopt` is
    # not included: enable it on its own.)
    SNAPSHOT_OPERATIONS = [Op::Rollback, Op::Promote, Op::DeferredDestroy,
                           Op::CloneSnapshot, Op::Snapshots, Op::Usage]

    # Longest dataset name the service accepts (ZFS allows 255).
    MAX_NAME_LENGTH = 200
    # A dataset name component: starts with a letter, digit or underscore,
    # then letters, digits and `_ . : -` (no spaces, no `%`).
    COMPONENT = /\A[A-Za-z0-9_][A-Za-z0-9_.:\-]*\z/

    SIZE_UNITS = {'K' => 1_u128 << 10, 'M' => 1_u128 << 20, 'G' => 1_u128 << 30,
                  'T' => 1_u128 << 40, 'P' => 1_u128 << 50, 'E' => 1_u128 << 60}

    getter prefix : String?
    getter max_volume_size : UInt64
    getter max_datasets : Int32
    getter operations : Set(Op)

    # *prefix* is the dataset below which the service works (for example
    # `"tank/vm"`); datasets are only accepted strictly below it.
    # *max_volume_size* is a size string or a byte count, *max_datasets*
    # counts volumes and snapshots below the prefix. Raises `ArgumentError`
    # for an invalid configuration (a bad prefix or size).
    def initialize(prefix : String? = nil, max_volume_size : Int | String = 0, max_datasets : Int = 0,
                   operations : Enumerable(Op) = [] of Op)
      @prefix = if p = prefix
                  raise ArgumentError.new("invalid prefix #{p.inspect}") unless Policy.dataset_name?(p)
                  p
                end
      @max_volume_size = if max_volume_size.is_a?(String)
                           max_volume_size.empty? ? 0_u64 : Policy.config_size(max_volume_size)
                         else
                           raise ArgumentError.new("negative max_volume_size") if max_volume_size < 0
                           max_volume_size.to_u64
                         end
      raise ArgumentError.new("negative max_datasets") if max_datasets < 0
      @max_datasets = max_datasets.to_i32
      @operations = operations.to_set
    end

    # :nodoc:
    def self.config_size(text : String) : UInt64
      parse_size(text)
    rescue Api::Invalid
      raise ArgumentError.new("invalid size #{text.inspect}")
    end

    # True for a dataset path: one or more valid components separated by `/`
    # (no `@` snapshot or `#` bookmark part, no `..`, no empty component, no
    # leading or trailing slash).
    def self.dataset_name?(name : String) : Bool
      return false if name.empty? || name.bytesize > MAX_NAME_LENGTH
      name.split('/', remove_empty: false).all? { |part| component?(part) }
    end

    # True for one name component (also used for snapshot short names).
    def self.component?(part : String) : Bool
      return false if part == "." || part == ".."
      part.bytesize <= MAX_NAME_LENGTH && COMPONENT.matches?(part)
    end

    # Parses a size (`"20G"`, `"1.5T"`, `"512m"`, `"4096"`, with an optional
    # trailing `B`/`iB`) into bytes. Raises `Api::Invalid` for anything else
    # and for zero.
    def self.parse_size(text : String) : UInt64
      m = /\A(\d{1,20})(?:\.(\d{1,12}))?([KMGTPEkmgtpe]?)(?:[iI]?[bB])?\z/.match(text)
      raise Api::Invalid.new(reason: "size") unless m
      whole = m[1].to_u128?
      raise Api::Invalid.new(reason: "size") unless whole
      unit = m[3].empty? ? 1_u128 : SIZE_UNITS[m[3][0].upcase]
      bytes = whole * unit
      if frac = m[2]?
        raise Api::Invalid.new(reason: "size") if unit == 1 && frac.to_u128 != 0
        bytes += frac.to_u128 * unit // (10_u128 ** frac.size)
      end
      raise Api::Invalid.new(reason: "size") if bytes == 0 || bytes > UInt64::MAX
      bytes.to_u64
    end

    # Raises `Denied("unconfigured")` without a prefix and
    # `Denied("operation")` unless *op* was enabled.
    def allow!(op : Op) : Nil
      raise Api::Denied.new(reason: "unconfigured") unless @prefix
      raise Api::Denied.new(reason: "operation") unless @operations.includes?(op)
    end

    # A dataset path strictly below the prefix; the name as given.
    def dataset!(name : String) : String
      raise Api::Invalid.new(reason: "name") unless Policy.dataset_name?(name)
      raise Api::Denied.new(reason: "prefix") unless below?(name)
      name
    end

    # True when *name* (already syntactically valid) is strictly below the
    # prefix. Component-wise: `tank/vmx` is not below `tank/vm`.
    def below?(name : String) : Bool
      prefix = @prefix
      !prefix.nil? && name.starts_with?("#{prefix}/") && name.size > prefix.size + 1
    end

    # True when *name* is the prefix or below it.
    def within?(name : String) : Bool
      prefix = @prefix
      !prefix.nil? && (name == prefix || below?(name))
    end

    # A snapshot short name (the part after `@`).
    def snapshot_name!(name : String) : String
      raise Api::Invalid.new(reason: "snapshot name") unless Policy.component?(name)
      name
    end

    # A full snapshot name `volume@name` split into its parts; the volume is
    # checked like `dataset!`. Raises `Invalid` when there is not exactly one
    # `@` (a `#` bookmark fails the component check).
    def split_snapshot!(name : String) : {String, String}
      parts = name.split('@', remove_empty: false)
      raise Api::Invalid.new(reason: "snapshot name") unless parts.size == 2
      {dataset!(parts[0]), snapshot_name!(parts[1])}
    end

    # The root of a listing: empty means the prefix itself, otherwise the
    # name must be the prefix or below it.
    def listing_root!(root : String) : String
      prefix = @prefix || raise Api::Denied.new(reason: "unconfigured")
      return prefix if root.empty?
      raise Api::Invalid.new(reason: "name") unless Policy.dataset_name?(root)
      raise Api::Denied.new(reason: "prefix") unless within?(root)
      root
    end

    # Parses *text* and enforces `max_volume_size`.
    def size!(text : String) : UInt64
      bytes = Policy.parse_size(text)
      raise Api::LimitExceeded.new(limit: "volume_size") if bytes > @max_volume_size
      bytes
    end

    # Raises `LimitExceeded("datasets")` when *current* datasets and
    # snapshots below the prefix already reach the limit.
    def room!(current : Int) : Nil
      raise Api::LimitExceeded.new(limit: "datasets") if current >= @max_datasets
    end
  end
end
