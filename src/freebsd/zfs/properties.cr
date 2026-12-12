module FreeBSD::ZFS
  # Declarative dataset properties, built with the DSL of `ZFS.create`,
  # `ZFS.create_volume`, `Dataset#update`, `Snapshot#clone` and the
  # `filesystem` block of `Pool.create`:
  #
  # ```
  # FreeBSD::ZFS.create "tank/www" do
  #   mountpoint "/www"
  #   compression :zstd
  #   recordsize "1M"
  #   quota "50G" # or quota :none
  #   atime false # atime=off
  #   exec false
  #   user "com.example:role", "web" # user properties need a ':'
  #   prop "dnodesize", "auto"       # anything without a directive
  # end
  # ```
  #
  # Every directive records a property in zfs(8) syntax; libzfs parses and
  # validates the values (`"10G"`, `"lz4"`, …) when the properties are
  # applied, before anything is changed. A later directive for the same
  # property replaces the earlier one.
  class Properties
    def initialize
      @props = [] of {String, String}
    end

    # The properties in zfs(8) syntax, in the order they were given.
    def to_a : Array({String, String})
      @props.dup
    end

    def to_h : Hash(String, String)
      @props.to_h
    end

    def [](name : String) : String?
      @props.find { |key, _| key == name }.try &.[1]
    end

    def has_key?(name : String) : Bool
      @props.any? { |key, _| key == name }
    end

    def empty? : Bool
      @props.empty?
    end

    # --- escape hatch -----------------------------------------------------

    # Sets any property by its zfs(8) name.
    def prop(name : String, value : Value) : self
      set(name, ZFS.value_string(value))
    end

    # Sets a user property (`module:property`, e.g. `"com.example:role"`).
    def user(name : String, value : String) : self
      raise InvalidError.new("zfs_prop_user", "user property names need a ':' (got #{name.inspect})") unless name.includes?(':')
      set(name, value)
    end

    # --- placement --------------------------------------------------------

    # `mountpoint`: a path, `:none` or `:legacy`.
    def mountpoint(path : String | Path | Symbol) : self
      set("mountpoint", path.to_s)
    end

    # `canmount`: `true`, `false` or `:noauto`.
    def canmount(value : Bool | Symbol) : self
      set("canmount", ZFS.value_string(value))
    end

    # --- storage ----------------------------------------------------------

    # `compression`: `true` (the default algorithm), `false`, `:lz4`,
    # `:zstd`, `"zstd-19"`, `"gzip-9"`, …
    def compression(algorithm : Bool | Symbol | String) : self
      set("compression", ZFS.value_string(algorithm))
    end

    # `checksum`: `:on`, `:sha256`, `:blake3`, …
    def checksum(algorithm : Bool | Symbol | String) : self
      set("checksum", ZFS.value_string(algorithm))
    end

    # `recordsize` (power of two, e.g. `"128K"`, `"1M"` or bytes).
    def recordsize(size : String | Int) : self
      set("recordsize", size.to_s)
    end

    # `volblocksize` (volumes, create-only).
    def volblocksize(size : String | Int) : self
      set("volblocksize", size.to_s)
    end

    # `copies` (1–3).
    def copies(count : Int) : self
      set("copies", count.to_s)
    end

    # `dedup`: `false`, `true`, `:verify`, `"sha256,verify"`, …
    def dedup(value : Bool | Symbol | String) : self
      set("dedup", ZFS.value_string(value))
    end

    # `sync`: `:standard`, `:always` or `:disabled`.
    def sync(mode : Symbol | String) : self
      set("sync", mode.to_s)
    end

    # `logbias`: `:latency` or `:throughput`.
    def logbias(mode : Symbol | String) : self
      set("logbias", mode.to_s)
    end

    # `primarycache` / `secondarycache`: `:all`, `:metadata` or `:none`.
    def primarycache(mode : Symbol | String) : self
      set("primarycache", mode.to_s)
    end

    # :ditto:
    def secondarycache(mode : Symbol | String) : self
      set("secondarycache", mode.to_s)
    end

    # `special_small_blocks` (size).
    def special_small_blocks(size : String | Int) : self
      set("special_small_blocks", size.to_s)
    end

    # `redundant_metadata`: `:all`, `:most`, `:some` or `:none`.
    def redundant_metadata(mode : Symbol | String) : self
      set("redundant_metadata", mode.to_s)
    end

    # --- space ------------------------------------------------------------

    # `quota`: a size (`"10G"`, bytes) or `:none`.
    def quota(size : String | Int | Symbol) : self
      set("quota", size.to_s)
    end

    # `refquota`: a size or `:none`.
    def refquota(size : String | Int | Symbol) : self
      set("refquota", size.to_s)
    end

    # `reservation`: a size or `:none`.
    def reservation(size : String | Int | Symbol) : self
      set("reservation", size.to_s)
    end

    # `refreservation`: a size, `:none` or `:auto`.
    def refreservation(size : String | Int | Symbol) : self
      set("refreservation", size.to_s)
    end

    # `volsize` (volumes).
    def volsize(size : String | Int) : self
      set("volsize", size.to_s)
    end

    # --- behaviour --------------------------------------------------------

    # `atime`.
    def atime(value : Bool) : self
      set("atime", ZFS.value_string(value))
    end

    # `relatime`.
    def relatime(value : Bool) : self
      set("relatime", ZFS.value_string(value))
    end

    # `readonly`.
    def readonly(value : Bool = true) : self
      set("readonly", ZFS.value_string(value))
    end

    # `exec`.
    def exec(value : Bool) : self
      set("exec", ZFS.value_string(value))
    end

    # `setuid`.
    def setuid(value : Bool) : self
      set("setuid", ZFS.value_string(value))
    end

    # `devices`.
    def devices(value : Bool) : self
      set("devices", ZFS.value_string(value))
    end

    # `xattr`: `true`, `false`, `:sa` or `:dir`.
    def xattr(value : Bool | Symbol) : self
      set("xattr", ZFS.value_string(value))
    end

    # `snapdir`: `:hidden` or `:visible`.
    def snapdir(mode : Symbol | String) : self
      set("snapdir", mode.to_s)
    end

    # `aclmode`: `:discard`, `:groupmask`, `:passthrough` or `:restricted`.
    def aclmode(mode : Symbol | String) : self
      set("aclmode", mode.to_s)
    end

    # `aclinherit`: `:discard`, `:noallow`, `:restricted`, `:passthrough`, …
    def aclinherit(mode : Symbol | String) : self
      set("aclinherit", mode.to_s)
    end

    # `volmode` (volumes): `:default`, `:geom`, `:dev` or `:none`.
    def volmode(mode : Symbol | String) : self
      set("volmode", mode.to_s)
    end

    # `jailed`: the dataset can be delegated to a jail (`Dataset#jail`).
    def jailed(value : Bool = true) : self
      set("jailed", ZFS.value_string(value))
    end

    # --- create-only ------------------------------------------------------

    # `casesensitivity`: `:sensitive`, `:insensitive` or `:mixed`.
    def casesensitivity(mode : Symbol | String) : self
      set("casesensitivity", mode.to_s)
    end

    # `normalization`: `:none`, `:formC`, `:formD` or `:formKC`, `:formKD`.
    def normalization(form : Symbol | String) : self
      set("normalization", form.to_s)
    end

    # `utf8only`.
    def utf8only(value : Bool = true) : self
      set("utf8only", ZFS.value_string(value))
    end

    private def set(name : String, value : String) : self
      @props.reject! { |key, _| key == name }
      @props << {name, value}
      self
    end
  end

  # Builds a `Properties` with the DSL, without applying it.
  def self.properties(&) : Properties
    props = Properties.new
    with props yield props
    props
  end
end
