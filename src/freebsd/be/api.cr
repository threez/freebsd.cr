module FreeBSD::BE
  alias PropValue = String | Bool

  # One boot environment, as listed by bectl(8).
  #
  # The space values are bytes: `used` is everything the BE (and its
  # snapshots) uses, `used_by_dataset` what is unique to it and
  # `referenced` the size it presents.
  record Entry,
    name : String,
    dataset : String,
    active : Bool,
    nextboot : Bool,
    mounted : String?,
    mountpoint : String?,
    origin : String?,
    created : Time?,
    used : UInt64?,
    used_by_dataset : UInt64?,
    used_by_snapshots : UInt64?,
    referenced : UInt64? do
    # Builds an entry from libbe's property list (`be_get_bootenv_props`).
    # Only `name`/`dataset`/`active`/`nextboot` are always present; "-",
    # "" and "none" stand for an unset value.
    def self.from_props(props : Hash(String, PropValue)) : Entry
      new(
        name: Entry.str(props, "name") || "",
        dataset: Entry.str(props, "dataset") || "",
        active: props["active"]? == true,
        nextboot: props["nextboot"]? == true,
        mounted: Entry.str(props, "mounted"),
        mountpoint: Entry.str(props, "mountpoint"),
        origin: Entry.str(props, "origin"),
        created: Entry.time(props, "creation"),
        used: Entry.num(props, "used"),
        used_by_dataset: Entry.num(props, "usedds"),
        used_by_snapshots: Entry.num(props, "usedsnap"),
        referenced: Entry.num(props, "referenced"))
    end

    # :nodoc:
    def self.str(props : Hash(String, PropValue), key : String) : String?
      value = props[key]?
      return unless value.is_a?(String)
      value.in?("", "-", "none") ? nil : value
    end

    # :nodoc:
    def self.num(props : Hash(String, PropValue), key : String) : UInt64?
      str(props, key).try(&.to_u64?)
    end

    # :nodoc:
    def self.time(props : Hash(String, PropValue), key : String) : Time?
      str(props, key).try(&.to_i64?).try { |seconds| Time.unix(seconds) }
    end

    # bectl(8)'s Active column: `"N"` (running now), `"R"` (used on the
    # next boot), `"NR"` for both and `"-"` for neither.
    def flags : String
      flags = String.build do |io|
        io << 'N' if active
        io << 'R' if nextboot
      end
      flags.empty? ? "-" : flags
    end

    # A one-line summary (name, flags, mount point, space, creation).
    def to_s(io : IO) : Nil
      io << name << ' ' << flags << ' ' << (mountpoint || "-") << ' '
      io << (used.try { |bytes| BE.format_size(bytes) } || "-")
      if time = created
        io << ' ' << time.to_utc.to_s("%Y-%m-%d %H:%M")
      end
    end
  end

  # A snapshot of a boot environment.
  record Snapshot, name : String, dataset : String, created : Time?, used : UInt64?, referenced : UInt64? do
    def self.from_props(props : Hash(String, PropValue)) : Snapshot
      new(
        name: Entry.str(props, "name") || "",
        dataset: Entry.str(props, "dataset") || "",
        created: Entry.time(props, "creation"),
        used: Entry.num(props, "used"),
        referenced: Entry.num(props, "referenced"))
    end
  end

  # Formats a byte count like zfs(8) does (`1.5G`, `340M`).
  def self.format_size(bytes : UInt64) : String
    return "#{bytes}B" if bytes < 1024
    units = {'K', 'M', 'G', 'T', 'P', 'E'}
    value = bytes.to_f
    unit = 0
    while value >= 1024 && unit < units.size
      value /= 1024
      unit += 1
    end
    text = value < 10 ? "%.2f" % value : (value < 100 ? "%.1f" % value : "%.0f" % value)
    text = text.rstrip('0').rstrip('.') if text.includes?('.')
    "#{text}#{units[unit - 1]}"
  end

  # Longest BE name this binding accepts (libbe also subtracts the length
  # of the BE root, so a root can make this smaller).
  MAX_NAME = 255

  # True when *name* is usable as a boot environment name: ASCII letters,
  # digits, `-`, `_` and `.` only (no `/`, `@`, spaces or `:`), not `.` or
  # `..`, at most `MAX_NAME` bytes. Pure Crystal (libbe's
  # `be_validate_name` crashes without an open handle); a handle's
  # `valid_name?` adds libbe's own check on top.
  def self.valid_name?(name : String) : Bool
    return false if name.empty? || name.bytesize > MAX_NAME || name.in?(".", "..")
    name.each_char.all? { |char| char.ascii_alphanumeric? || char.in?('-', '_', '.') }
  end

  # libbe's BE_ERR_INVALIDNAME
  INVALID_NAME_CODE = 1

  # :nodoc:
  def self.check_no_nul!(value : String, what : String = "name") : String
    raise ArgumentError.new("#{what} contains a NUL byte") if value.byte_index(0_u8)
    value
  end

  # Raises `InvalidNameError` unless *name* is a boot environment name
  # (`valid_name?`): no `/`, `@`, `..`, blanks or NUL, so a name cannot
  # address a dataset outside the BE root. Returns *name*.
  def self.check_name!(name : String) : String
    unless valid_name?(name)
      raise InvalidNameError.new("be", "invalid boot environment name #{name.inspect}", INVALID_NAME_CODE)
    end
    name
  end

  # Raises `InvalidNameError` unless *snapshot* is a snapshot name part
  # (`daily`: letters, digits, `-`, `_`, `.`, `:`; no `/`, `@`, blanks, NUL).
  def self.check_snapshot_name!(snapshot : String) : String
    ok = !snapshot.empty? && snapshot.bytesize <= MAX_NAME &&
         snapshot.each_char.all? { |char| char.ascii_alphanumeric? || char.in?('-', '_', '.', ':') }
    raise InvalidNameError.new("be", "invalid snapshot name #{snapshot.inspect}", INVALID_NAME_CODE) unless ok
    snapshot
  end

  # Raises `InvalidNameError` unless *reference* is `name@snapshot` below
  # the BE root *root*: either relative (`be@snap`, both parts checked) or
  # a full dataset path that starts with `<root>/`. A path to a dataset
  # anywhere else on the pool is refused.
  def self.check_snapshot_ref!(root : String, reference : String) : String
    if reference.includes?('/')
      check_snapshot_path!(root, reference)
    else
      name, at, snap = reference.partition('@')
      check_name!(name)
      check_snapshot_name!(snap) unless at.empty?
    end
    reference
  end

  private def self.check_snapshot_path!(root : String, reference : String) : Nil
    prefix = "#{root}/"
    dataset, at, snap = reference.partition('@')
    name = dataset.starts_with?(prefix) ? dataset[prefix.size..] : ""
    bad = reference.byte_index(0_u8) || at.empty? || name.empty? || name.includes?('/') ||
          reference.count('@') != 1 || reference.split('/').any? { |part| part.empty? || part.in?(".", "..") }
    raise InvalidNameError.new("be", "snapshot #{reference.inspect} is not below #{root}", INVALID_NAME_CODE) if bad
    check_name!(name)
    check_snapshot_name!(snap)
  end

  # Opens libbe on *root*, a BE root dataset such as `"zroot/ROOT"`, or on
  # the BE root of the running system (`nil`). Raises `NoPoolError` when
  # the host did not boot from a ZFS boot environment.
  def self.open(root : String? = nil) : Handle
    {% if flag?(:freebsd) %}
      Handle.new(root)
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # Like `open`, closing the handle after the block.
  def self.open(root : String? = nil, & : Handle -> T) : T forall T
    handle = open(root)
    begin
      yield handle
    ensure
      handle.close
    end
  end

  {% if flag?(:freebsd) %}
    # A libbe handle: the BE root it works on plus its error state. Not
    # thread-safe; `close` it (or use the block form of `BE.open`).
    class Handle
      getter root : String

      # :nodoc:
      def initialize(@init_root : String?)
        @ptr = LibBe::Handle.null
        @root = ""
        init
      end

      private def init : Nil
        root = @init_root
        @ptr = root ? LibBe.libbe_init(root) : LibBe.libbe_init(nil)
        if @ptr.null?
          raise NoPoolError.new("libbe_init", "libbe_init #{@init_root || "(running system)"}: the host did not boot from a ZFS boot environment (or the root is missing, or /boot and / are on different file systems)", LibBe::ERR_NOPOOL)
        end
        LibBe.libbe_print_on_error(@ptr, false)
        @root = String.new(LibBe.be_root_path(@ptr))
      end

      # libbe reads the active and next-boot datasets once, in
      # `libbe_init`, and keeps using them: after a change of what boots
      # (`be_activate`), listing flags and `nextboot_name` read stale state
      # (and `be_nextboot_name` can crash). Starting libbe again gives bectl's
      # behaviour, where every command is a new process.
      private def refresh : Nil
        LibBe.libbe_close(@ptr)
        @ptr = LibBe::Handle.null
        init
      end

      # Closes libbe's handle when collected, in a single-threaded build only
      # (a finalizer runs on any thread; libbe/libzfs are not thread-safe).
      # In a multi-threaded build call `close` or use `BE.open { }`.
      def finalize
        {% unless flag?(:preview_mt) || flag?(:execution_context) %}
          close
        {% end %}
      end

      # Releases libbe's resources; the handle is unusable afterwards.
      def close : Nil
        return if @ptr.null?
        LibBe.libbe_close(@ptr)
        @ptr = LibBe::Handle.null
      end

      def closed? : Bool
        @ptr.null?
      end

      # Name of the booted BE (may belong to another BE root).
      def active_name : String
        text LibBe.be_active_name(live)
      end

      def active_path : String
        text LibBe.be_active_path(live)
      end

      # Name of the BE used on the next boot (a temporary activation wins).
      def nextboot_name : String
        text LibBe.be_nextboot_name(live)
      end

      def nextboot_path : String
        text LibBe.be_nextboot_path(live)
      end

      # All boot environments of this root, oldest first (bectl list).
      def list : Array(Entry)
        entries = [] of Entry
        with_list("be_get_bootenv_props") do |nvl|
          check "be_get_bootenv_props", @root, LibBe.be_get_bootenv_props(live, nvl)
          each_nvlist(nvl) { |_, props| entries << Entry.from_props(props) }
        end
        entries.sort_by! { |entry| entry.created || Time.unix(0) }
      end

      # The boot environment *name*, or nil.
      def []?(name : String) : Entry?
        list.find { |entry| entry.name == name }
      end

      # The boot environment *name*; raises `NotFoundError`.
      def [](name : String) : Entry
        self[name]? || raise NotFoundError.new("list", "list #{name}: no such boot environment under #{@root}", LibBe::ERR_NOENT)
      end

      # True when a boot environment of that name exists (with
      # `mountpoint=/`).
      def exists?(name : String) : Bool
        return false unless BE.valid_name?(name)
        LibBe.be_exists(live, name) == LibBe::ERR_SUCCESS
      end

      # Snapshots of the boot environment *name*, oldest first.
      def snapshots(name : String) : Array(Snapshot)
        BE.check_name!(name)
        snaps = [] of Snapshot
        dataset = concat(name)
        with_list("be_get_dataset_snapshots") do |nvl|
          check "be_get_dataset_snapshots", name, LibBe.be_get_dataset_snapshots(live, dataset, nvl)
          each_nvlist(nvl) { |_, props| snaps << Snapshot.from_props(props) }
        end
        snaps.sort_by! { |snap| snap.created || Time.unix(0) }
      end

      # Snapshots *name* as `name@snapshot` (a date-based name when
      # *snapshot* is nil) and returns that full name.
      def snapshot(name : String, snapshot : String? = nil, *, recursive : Bool = false) : String
        BE.check_name!(name)
        BE.check_snapshot_name!(snapshot) if snapshot
        result = Bytes.new(LibBe::MAXPATHLEN + 1)
        check "be_snapshot", name, LibBe.be_snapshot(live, name, snapshot, recursive, result.to_unsafe)
        String.new(result.to_unsafe)
      end

      # True when *snapshot* has the name libbe gives automatic snapshots.
      def auto_snapshot_name?(snapshot : String) : Bool
        # libbe looks for the "@" of a full snapshot name.
        snapshot = "be@#{snapshot}" unless snapshot.includes?('@')
        LibBe.be_is_auto_snapshot_name(live, snapshot)
      end

      # Creates the boot environment *name*:
      #
      # - without options: a clone of the running BE
      # - `from: "other"`: a clone of that BE (`bectl create -e other`);
      #   `from: "other@snap"` clones that snapshot
      # - `snapshot: "other@snap"` (a BE-relative or full snapshot name):
      #   clone of that snapshot; *depth* limits how many child datasets
      #   are cloned (0 none, nil all)
      # - `empty: true`: a BE without content, to populate yourself
      #   (`zfs receive`, an installer)
      def create(name : String, *, from : String? = nil, snapshot : String? = nil, depth : Int32? = nil, empty : Bool = false) : Nil
        if from && snapshot
          raise ArgumentError.new("pass either from: or snapshot:, not both")
        end
        raise ArgumentError.new("empty: excludes from:/snapshot:") if empty && (from || snapshot)
        # libbe does not check the name before cloning (a "/" would make a
        # nested dataset, and the clone fails with a generic zfs error).
        raise InvalidNameError.new("be_create", "invalid boot environment name #{name.inspect}", LibBe::ERR_INVALIDNAME) unless BE.valid_name?(name)
        if from && from.includes?('@')
          snapshot = from
          from = nil
        end
        BE.check_name!(from) if from
        if empty
          check "be_create_empty", name, LibBe.be_create_empty(live, name)
        elsif snapshot
          path = snapshot_path(snapshot)
          rc = if d = depth
                 LibBe.be_create_depth(live, name, path, d)
               else
                 LibBe.be_create_from_existing_snap(live, name, path)
               end
          check "be_create", name, rc
        elsif from
          check "be_create", name, LibBe.be_create_from_existing(live, name, from)
        else
          check "be_create", name, LibBe.be_create(live, name)
        end
      end

      # Boots *name* next time; with *temporary* only once (zfsbootcfg(8)
      # style boot-once), after which the previous choice applies again.
      def activate(name : String, *, temporary : Bool = false) : Nil
        BE.check_name!(name)
        check "be_activate", name, LibBe.be_activate(live, name, temporary)
        refresh
      end

      # Removes a temporary activation (`temporary: true`). A permanent
      # deactivate is documented as setting `canmount=noauto`, but libbe on
      # 15.2 answers it with an error (bectl has no such command): activate
      # another boot environment instead.
      def deactivate(name : String, *, temporary : Bool = false) : Nil
        BE.check_name!(name)
        check "be_deactivate", name, LibBe.be_deactivate(live, name, temporary)
        refresh
      end

      # Mounts *name* at *at* (a fresh directory below $TMPDIR when nil)
      # and returns the mount point. *deep* also mounts child datasets.
      def mount(name : String, *, at : String? = nil, force : Bool = false, deep : Bool = false) : String
        BE.check_name!(name)
        BE.check_no_nul!(at, "mount point") if at
        flags = (force ? LibBe::MNT_FORCE : 0) | (deep ? LibBe::MNT_DEEP : 0)
        result = Bytes.new(LibBe::MAXPATHLEN + 1)
        check "be_mount", name, LibBe.be_mount(live, name, at, flags, result.to_unsafe)
        String.new(result.to_unsafe)
      end

      # Unmounts *name* (and removes a mount point libbe created).
      def unmount(name : String, *, force : Bool = false) : Nil
        BE.check_name!(name)
        check "be_unmount", name, LibBe.be_unmount(live, name, force ? LibBe::MNT_FORCE : 0)
      end

      # Mounts *name*, yields the mount point (e.g. as a jail `path`, or to
      # edit files in it) and unmounts afterwards. A normal unmount is tried
      # first and its failure (busy mount) is raised; only when the block
      # itself raised is the unmount forced (and its own failure ignored so
      # the block's exception is the one you see). `force_unmount: true`
      # forces the unmount after a successful block too.
      def with_mounted(name : String, *, at : String? = nil, deep : Bool = false, force_unmount : Bool = false, & : String -> T) : T forall T
        path = mount(name, at: at, deep: deep)
        completed = false
        begin
          result = yield path
          completed = true
          result
        ensure
          if completed
            unmount(name, force: force_unmount)
          else
            begin
              unmount(name, force: true)
            rescue
              # keep the exception of the block
            end
          end
        end
      end

      # The boot environment mounted at *path*, if any.
      def mounted_at(path : String) : Entry?
        with_list("be_mounted_at") do |nvl|
          return nil unless LibBe.be_mounted_at(live, path, nvl) == LibBe::ERR_SUCCESS
          entry = Entry.from_props(read_props(nvl))
          # be_mounted_at fills a flat dataset property list (no "name"
          # key): take the BE from the list in that case.
          return entry unless entry.name.empty?
          return list.find { |candidate| candidate.mounted == path }
        end
        nil
      end

      # Renames *old* to *new* without unmounting it.
      def rename(old : String, new : String) : Nil
        BE.check_name!(old)
        BE.check_name!(new)
        check "be_rename", old, LibBe.be_rename(live, old, new)
      end

      # Destroys *name* with its children. *force* also destroys a mounted
      # BE; *origin* the snapshot it was cloned from, *auto_origin* that
      # snapshot only when libbe created it automatically. The running BE
      # raises `ActiveError`.
      def destroy(name : String, *, force : Bool = false, origin : Bool = false, auto_origin : Bool = false) : Nil
        BE.check_name!(name)
        opts = 0
        opts |= LibBe::DESTROY_FORCE if force
        opts |= LibBe::DESTROY_ORIGIN if origin
        opts |= LibBe::DESTROY_AUTOORIGIN if auto_origin
        check "be_destroy", name, LibBe.be_destroy(live, name, opts)
      end

      # Writes a snapshot stream of *name* to *io* (`bectl export`).
      def export(name : String, io : IO::FileDescriptor) : Nil
        BE.check_name!(name)
        check "be_export", name, LibBe.be_export(live, name, io.fd)
      end

      # Creates *name* from a stream written by `export`.
      #
      # The stream is applied like `zfs receive`: only import streams you
      # made yourself (a foreign stream can carry its own `mountpoint`,
      # `setuid` and `devices`; libbe's handling of those was not verified).
      # Mount the result with `mount` (at a directory you choose) to look at it.
      def import(name : String, io : IO::FileDescriptor) : Nil
        BE.check_name!(name)
        check "be_import", name, LibBe.be_import(live, name, io.fd)
      end

      # Appends *message* to the pool history (zpool history).
      def log_history(message : String) : Nil
        BE.check_no_nul!(message, "message")
        check "be_log_history", message, LibBe.be_log_history(live, message)
      end

      # True when *name* is valid by `BE.valid_name?` and by libbe's own
      # `be_validate_name` (which also checks the length against the root).
      def valid_name?(name : String) : Bool
        BE.valid_name?(name) && LibBe.be_validate_name(live, name) == LibBe::ERR_SUCCESS
      end

      # `<root>/<name>`, the dataset of a boot environment.
      def dataset(name : String) : String
        concat(name)
      end

      private def live : LibBe::Handle
        raise Error.new("be", "boot environment handle is closed") if @ptr.null?
        @ptr
      end

      private def text(ptr : LibC::Char*) : String
        ptr.null? ? "" : String.new(ptr)
      end

      private def concat(name : String) : String
        result = Bytes.new(LibBe::MAXPATHLEN + 1)
        check "be_root_concat", name, LibBe.be_root_concat(live, name, result.to_unsafe)
        String.new(result.to_unsafe)
      end

      # `be@snap` is relative to the BE root; names with `/` are full.
      private def snapshot_path(snapshot : String) : String
        BE.check_snapshot_ref!(@root, snapshot)
        snapshot.includes?('/') ? snapshot : concat(snapshot)
      end

      private def check(op : String, subject : String, code : Int32) : Nil
        return if code == LibBe::ERR_SUCCESS
        raise Error.from_code(op, subject, code, text(LibBe.libbe_error_description(@ptr)))
      end

      private def with_list(op : String, & : LibNvpair::Nvlist ->) : Nil
        nvl = LibNvpair::Nvlist.null
        check op, @root, LibBe.be_prop_list_alloc(pointerof(nvl))
        begin
          yield nvl
        ensure
          LibBe.be_prop_list_free(nvl)
        end
      end

      # Each pair of *nvl* is a name and a nested property list.
      private def each_nvlist(nvl : LibNvpair::Nvlist, & : String, Hash(String, PropValue) ->) : Nil
        pair = LibNvpair.nvlist_next_nvpair(nvl, LibNvpair::Nvpair.null)
        until pair.null?
          if LibNvpair.nvpair_type(pair) == LibNvpair::DATA_TYPE_NVLIST
            sub = LibNvpair::Nvlist.null
            LibNvpair.nvpair_value_nvlist(pair, pointerof(sub))
            yield String.new(LibNvpair.nvpair_name(pair)), read_props(sub)
          end
          pair = LibNvpair.nvlist_next_nvpair(nvl, pair)
        end
      end

      # String, uint64 and boolean values of a property list (numbers as
      # strings, like libbe's own).
      private def read_props(nvl : LibNvpair::Nvlist) : Hash(String, PropValue)
        props = {} of String => PropValue
        pair = LibNvpair.nvlist_next_nvpair(nvl, LibNvpair::Nvpair.null)
        until pair.null?
          key = String.new(LibNvpair.nvpair_name(pair))
          case LibNvpair.nvpair_type(pair)
          when LibNvpair::DATA_TYPE_STRING
            str = Pointer(LibC::Char).null
            LibNvpair.nvpair_value_string(pair, pointerof(str))
            props[key] = String.new(str) unless str.null?
          when LibNvpair::DATA_TYPE_UINT64
            num = 0_u64
            LibNvpair.nvpair_value_uint64(pair, pointerof(num))
            props[key] = num.to_s
          when LibNvpair::DATA_TYPE_BOOLEAN_VALUE
            flag = 0
            LibNvpair.nvpair_value_boolean_value(pair, pointerof(flag))
            props[key] = flag != 0
          when LibNvpair::DATA_TYPE_BOOLEAN
            props[key] = true
          end
          pair = LibNvpair.nvlist_next_nvpair(nvl, pair)
        end
        props
      end
    end
  {% end %}
end
