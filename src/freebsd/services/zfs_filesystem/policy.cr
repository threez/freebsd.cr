require "./api"
require "../zfs/policy"

module FreeBSD::Services::ZfsFilesystem
  # What the service allows: where filesystems, templates and the trash are, the
  # name pattern, the largest quota and the number of datasets. Pure checks, no I/O.
  # The default `Policy.new` has no prefix and denies everything.
  class Policy
    # Seconds since the epoch and a random part, appended to a name in the trash.
    TRASH_SUFFIX = /\.[0-9]{1,19}\.[0-9a-f]{8}\z/
    MAX_NAME     = 64

    getter prefix : String
    getter templates : String
    getter trash : String
    getter name : Regex
    getter max_quota : UInt64
    getter max_datasets : Int32

    # *prefix*: the dataset right below which the filesystems are created
    # (`"tank/jails"`); they inherit its `mountpoint` and other properties. *templates*: the
    # dataset below which snapshots may be cloned (`"tank/templates"`; the service never changes
    # anything there). *trash*: the dataset `trash` moves to, in the same pool
    # (`"tank/trash"`). All three must exist, and none may be the same as or (except for the
    # trash below the prefix) inside another. *name*: the pattern names must match entirely.
    # *max_quota*: a size string, the largest and the default quota; *max_datasets*: how many
    # filesystems and snapshots may exist below the prefix and in the trash.
    def initialize(@prefix : String = "", @templates : String = "", @trash : String = "", @name : Regex = /\A\z/,
                   max_quota : String = "1G", @max_datasets : Int32 = 0)
      @max_quota = Policy.parse_size?(max_quota) || raise ArgumentError.new("invalid max_quota #{max_quota.inspect}")
      raise ArgumentError.new("negative max_datasets") if @max_datasets < 0
      return if @prefix.empty?
      {@prefix, @templates, @trash}.each do |dataset|
        raise ArgumentError.new("invalid dataset #{dataset.inspect}") unless Zfs::Policy.dataset_name?(dataset)
      end
      raise ArgumentError.new("the trash is in another pool than the prefix") if @prefix.split('/').first != @trash.split('/').first
      overlaps = {inside?(@prefix, @trash), inside?(@trash, @templates), inside?(@templates, @trash),
                  inside?(@prefix, @templates), inside?(@templates, @prefix)}
      if overlaps.includes?(true)
        raise ArgumentError.new("prefix, templates and trash overlap")
      end
    end

    # True when *dataset* is *parent* or below it.
    private def inside?(dataset : String, parent : String) : Bool
      dataset == parent || dataset.starts_with?("#{parent}/")
    end

    # :nodoc:
    def self.parse_size?(text : String) : UInt64?
      Zfs::Policy.parse_size(text)
    rescue Zfs::Api::Invalid
      nil
    end

    def configured? : Bool
      !@prefix.empty?
    end

    # Raises `Denied("unconfigured")` without a prefix.
    def configured! : Nil
      raise Api::Denied.new(reason: "unconfigured") unless configured?
    end

    # The dataset of the filesystem *name*.
    def dataset!(name : String) : String
      configured!
      match = @name.match(name)
      if name.bytesize > MAX_NAME || match.nil? || match.begin != 0 || match.end != name.size || !Zfs::Policy.component?(name)
        raise Api::Invalid.new(reason: "name")
      end
      dataset = "#{@prefix}/#{name}"
      raise Api::Invalid.new(reason: "name") if inside?(@trash, dataset)
      dataset
    end

    # The dataset in the trash that *trashed* (what `trash` returned) names.
    def trashed!(trashed : String) : String
      configured!
      if trashed.bytesize > MAX_NAME + 32 || !Zfs::Policy.component?(trashed) || !trashed.matches?(TRASH_SUFFIX)
        raise Api::Invalid.new(reason: "name")
      end
      "#{@trash}/#{trashed}"
    end

    # The name *name* gets in the trash.
    def trash_name(name : String, now : Time, salt : String) : String
      "#{name}.#{now.to_unix}.#{salt}"
    end

    # The template snapshot (`"base-15@v3"`) as a full name.
    def template!(template : String) : String
      configured!
      parts = template.split('@', remove_empty: false)
      dataset = "#{@templates}/#{parts[0]}"
      unless parts.size == 2 && Zfs::Policy.dataset_name?(dataset) && Zfs::Policy.component?(parts[1])
        raise Api::Invalid.new(reason: "template")
      end
      "#{dataset}@#{parts[1]}"
    end

    def snapshot!(snapshot : String) : String
      raise Api::Invalid.new(reason: "snapshot name") unless Zfs::Policy.component?(snapshot) && snapshot.bytesize <= MAX_NAME
      snapshot
    end

    # The quota in bytes; the empty text is the maximum.
    def quota!(text : String) : UInt64
      return @max_quota if text.empty?
      bytes = Policy.parse_size?(text) || raise Api::Invalid.new(reason: "quota")
      raise Api::LimitExceeded.new(limit: "quota") if bytes > @max_quota
      bytes
    end

    # Raises `LimitExceeded("datasets")` when *current* reaches the limit.
    def room!(current : Int) : Nil
      raise Api::LimitExceeded.new(limit: "datasets") if current >= @max_datasets
    end
  end
end
