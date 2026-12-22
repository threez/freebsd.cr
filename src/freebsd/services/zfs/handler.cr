require "../../zfs"
require "./policy"

module FreeBSD::Services::Zfs
  # The ZFS service: templates, clones and snapshots of volumes below one
  # dataset prefix, with the limits of a `Policy`. It wraps `FreeBSD::ZFS`
  # (`Template`, `Volume#grow_to`, `#dependents`, `#rollback_blockers`); it
  # runs as a root process without `cap_enter` (libzfs needs `/dev/zfs`, the
  # zvol device nodes are opened by path).
  #
  # Every request is validated by the `Policy` before libzfs is touched, so a
  # denied request changes nothing. `destroy` and `grow` only touch volumes
  # that carry the `MANAGED_PROPERTY` marker the service set when it created
  # them. The service never mounts, sends or receives; rollback (always `-r`), promote and deferred destroy only run on managed volumes when the policy enables them.
  #
  # ```
  # policy = FreeBSD::Services::Zfs::Policy.new(prefix: "tank/vm", max_volume_size: "100G",
  #   max_datasets: 200, operations: FreeBSD::Services::Zfs::Policy::ALL_OPERATIONS)
  # server = FreeBSD::Services::Zfs::Server.new(policy)
  # ```
  class Server < Api::Handler
    getter policy : Policy

    def initialize(@policy : Policy = Policy.new)
      @lock = Mutex.new # serialises the mutating requests: limits are checked against a stable count
    end

    def create_template(name : String, size : String, snapshot : String) : Nil
      make_template(name, size, snapshot, nil)
    end

    def create_template_from(name : String, size : String, snapshot : String, image : IO::FileDescriptor) : Nil
      make_template(name, size, snapshot, image)
    end

    def clone(template : String, target : String, size : String) : Nil
      @policy.allow!(Policy::Op::Clone)
      template = @policy.dataset!(template)
      target = @policy.dataset!(target)
      bytes = size.empty? ? nil : @policy.size!(size)
      @lock.synchronize do
        guarded("clone", target) do
          golden, origin_size = managed_volume(template) do |vol|
            snap = vol.user_properties[TEMPLATE_PROPERTY]?.try { |prop| prop.local? ? prop.value : nil }
            raise Api::Denied.new(reason: "unmanaged") unless snap && Policy.component?(snap)
            {snap, vol.size}
          end
          raise Api::LimitExceeded.new(limit: "volume_size") if origin_size > @policy.max_volume_size
          @policy.room!(count_below)
          ::FreeBSD::ZFS::Template.new(template, golden)
            .clone(target, size: bytes, properties: {MANAGED_PROPERTY => MANAGED_VALUE}).close
        end
      end
      nil
    end

    def snapshot(volume : String, name : String) : Nil
      @policy.allow!(Policy::Op::Snapshot)
      volume = @policy.dataset!(volume)
      name = @policy.snapshot_name!(name)
      @lock.synchronize do
        guarded("snapshot", "#{volume}@#{name}") do
          managed_volume(volume) { }
          @policy.room!(count_below)
          ::FreeBSD::ZFS.snapshot("#{volume}@#{name}", properties: {MANAGED_PROPERTY => MANAGED_VALUE}).close
        end
      end
      nil
    end

    def rollback_blockers(volume : String, snapshot : String) : Hash(String, Array(String))
      @policy.allow!(Policy::Op::RollbackBlockers)
      volume = @policy.dataset!(volume)
      snapshot = @policy.snapshot_name!(snapshot)
      guarded("rollback_blockers", volume) do
        pairs(open_volume(volume) { |vol| vol.rollback_blockers("#{volume}@#{snapshot}") })
      end
    end

    def grow(volume : String, size : String) : Nil
      @policy.allow!(Policy::Op::Grow)
      volume = @policy.dataset!(volume)
      bytes = @policy.size!(size)
      @lock.synchronize do
        guarded("grow", volume) do
          managed_volume(volume, &.grow_to(bytes))
        end
      end
      nil
    end

    def destroy(name : String) : Nil
      @policy.allow!(Policy::Op::Destroy)
      volume, short = name.includes?('@') ? @policy.split_snapshot!(name) : {@policy.dataset!(name), nil}
      @lock.synchronize do
        guarded("destroy", name, busy: true) do
          managed_volume(volume) do |vol|
            if short
              snap = ::FreeBSD::ZFS.snapshot!("#{volume}@#{short}")
              begin
                snap.destroy
              ensure
                snap.close
              end
            else
              vol.destroy(recursive: true)
            end
          end
        end
      end
      nil
    end

    def rollback(volume : String, snapshot : String) : Nil
      @policy.allow!(Policy::Op::Rollback)
      volume = @policy.dataset!(volume)
      snapshot = @policy.snapshot_name!(snapshot)
      @lock.synchronize do
        guarded("rollback", "#{volume}@#{snapshot}") do
          managed_volume(volume) do |vol|
            # libzfs destroys the clones of the newer snapshots along with
            # them: refuse instead (they are somebody's volumes).
            raise Api::Busy.new(name: "#{volume}@#{snapshot}") unless vol.rollback_blockers(snapshot).empty?
            vol.rollback(snapshot, destroy_newer: true)
          end
        end
      end
      nil
    end

    def promote(volume : String) : Nil
      @policy.allow!(Policy::Op::Promote)
      volume = @policy.dataset!(volume)
      @lock.synchronize do
        guarded("promote", volume) do
          managed_volume(volume) do |vol|
            origin = vol.origin || raise Api::Invalid.new(reason: "not a clone")
            origin_volume = origin.partition('@')[0]
            raise Api::Denied.new(reason: "prefix") unless @policy.below?(origin_volume)
            managed_volume(origin_volume) { }
            vol.promote
          end
        end
      end
      nil
    end

    def destroy_deferred(snapshot : String) : Nil
      @policy.allow!(Policy::Op::DeferredDestroy)
      volume, short = @policy.split_snapshot!(snapshot)
      @lock.synchronize do
        guarded("destroy_deferred", snapshot) do
          managed_volume(volume) do
            snap = ::FreeBSD::ZFS.snapshot!("#{volume}@#{short}")
            begin
              snap.destroy(defer: true)
            ensure
              snap.close
            end
          end
        end
      end
      nil
    end

    def clone_snapshot(snapshot : String, target : String, size : String) : Nil
      @policy.allow!(Policy::Op::CloneSnapshot)
      volume, short = @policy.split_snapshot!(snapshot)
      target = @policy.dataset!(target)
      bytes = size.empty? ? nil : @policy.size!(size)
      @lock.synchronize do
        guarded("clone_snapshot", target) do
          origin_size = managed_volume(volume, &.size)
          raise Api::LimitExceeded.new(limit: "volume_size") if origin_size > @policy.max_volume_size
          @policy.room!(count_below)
          ::FreeBSD::ZFS::Template.new(volume, short)
            .clone(target, size: bytes, properties: {MANAGED_PROPERTY => MANAGED_VALUE}).close
        end
      end
      nil
    end

    def snapshots(volume : String) : Array(SnapshotInfo)
      @policy.allow!(Policy::Op::Snapshots)
      volume = @policy.dataset!(volume)
      guarded("snapshots", volume) do
        open_volume(volume) do |vol|
          list = vol.snapshots
          begin
            list.map do |snap|
              SnapshotInfo.new(snap.snapshot_name, snap.created_at, snap.used, snap.referenced,
                snap.clones.select { |clone| @policy.within?(clone) }, snap.pending_delete?, managed?(snap))
            end
          ensure
            list.each(&.close)
          end
        end
      end
    end

    def usage(name : String) : Usage
      @policy.allow!(Policy::Op::Usage)
      target = name.empty? ? (@policy.prefix || raise Api::Denied.new(reason: "unconfigured")).partition('/')[0] : @policy.listing_root!(name)
      guarded("usage", target) do
        dataset = ::FreeBSD::ZFS.open(target)
        begin
          Usage.new(dataset.used, dataset.referenced, dataset.available)
        ensure
          dataset.close
        end
      end
    end

    def adopt(name : String) : Nil
      @policy.allow!(Policy::Op::Adopt)
      name = @policy.dataset!(name)
      @lock.synchronize do
        guarded("adopt", name) do
          open_volume(name) { |vol| vol.set(MANAGED_PROPERTY, MANAGED_VALUE) }
        end
      end
      nil
    end

    def list(prefix : String) : Array(Entry)
      @policy.allow!(Policy::Op::List)
      root = @policy.listing_root!(prefix)
      guarded("list", root) do
        datasets = ::FreeBSD::ZFS.list(root)
        begin
          datasets.compact_map do |dataset|
            next unless dataset.is_a?(::FreeBSD::ZFS::Volume) || dataset.is_a?(::FreeBSD::ZFS::Filesystem)
            Entry.new(dataset.kind.to_s.downcase, dataset.name, managed?(dataset))
          end
        ensure
          datasets.each(&.close)
        end
      end
    end

    def exists(name : String) : Bool
      @policy.allow!(Policy::Op::List)
      volume, short = name.includes?('@') ? @policy.split_snapshot!(name) : {@policy.dataset!(name), nil}
      guarded("exists", name) do
        kind = short ? ::FreeBSD::ZFS::Kind::Snapshot : ::FreeBSD::ZFS::Kind::Dataset
        next false unless ::FreeBSD::ZFS.exists?(name, kind)
        # Only what the service manages counts (a snapshot through its volume).
        dataset = ::FreeBSD::ZFS.open(volume)
        begin
          managed?(dataset)
        ensure
          dataset.close
        end
      end
    end

    def dependents(volume : String) : Hash(String, Array(String))
      @policy.allow!(Policy::Op::Dependents)
      volume = @policy.dataset!(volume)
      guarded("dependents", volume) do
        pairs(open_volume(volume, &.dependents))
      end
    end

    # ---- internals ----

    private def make_template(name : String, size : String, snapshot : String, image : IO::FileDescriptor?) : Nil
      @policy.allow!(Policy::Op::CreateTemplate)
      name = @policy.dataset!(name)
      snapshot = @policy.snapshot_name!(snapshot)
      bytes = @policy.size!(size)
      check_image!(image) if image
      @lock.synchronize do
        guarded("create_template", name) do
          @policy.room!(count_below)
          ::FreeBSD::ZFS::Template.create(name, bytes, snapshot: snapshot,
            properties: {MANAGED_PROPERTY => MANAGED_VALUE, TEMPLATE_PROPERTY => snapshot}) do |device|
            fill(device, image, bytes) if image
          end
        end
      end
      nil
    end

    # The image must be something one reads a stream from.
    private def check_image!(image : IO::FileDescriptor) : Nil
      type = image.info.type
      return if type.file? || type.pipe? || type.socket?
      raise Api::Invalid.new(reason: "image")
    rescue ::IO::Error
      raise Api::Invalid.new(reason: "image")
    end

    # Copies at most *limit* bytes of *image* to the zvol *device*; more data
    # than the volume holds is an error (the half-made volume is destroyed by
    # `Template.create`).
    private def fill(device : IO, image : IO::FileDescriptor, limit : UInt64) : Nil
      IO.copy(IO::Sized.new(image, read_size: limit.clamp(0_u64, Int64::MAX.to_u64).to_i64), device)
      raise Api::LimitExceeded.new(limit: "image_size") if image.read(Bytes.new(1)) > 0
    end

    # Datasets and snapshots below the prefix.
    private def count_below : Int32
      datasets = ::FreeBSD::ZFS.list((@policy.prefix || raise Api::Denied.new(reason: "unconfigured")), snapshots: true)
      begin
        datasets.size
      ensure
        datasets.each(&.close)
      end
    end

    private def managed?(dataset : ::FreeBSD::ZFS::Dataset) : Bool
      prop = dataset.user_properties[MANAGED_PROPERTY]?
      !prop.nil? && prop.local? && prop.value == MANAGED_VALUE
    end

    # Opens *name* as a volume (never any other kind), yields it and closes it.
    private def open_volume(name : String, &)
      dataset = ::FreeBSD::ZFS.open(name)
      begin
        volume = dataset.as?(::FreeBSD::ZFS::Volume) || raise Api::Denied.new(reason: "kind")
        yield volume
      ensure
        dataset.close
      end
    end

    # Like `open_volume`, and refuses a volume the service did not create.
    private def managed_volume(name : String, &)
      open_volume(name) do |volume|
        raise Api::Denied.new(reason: "unmanaged") unless managed?(volume)
        yield volume
      end
    end

    # Only clones inside the prefix are reported; snapshots left without one are dropped.
    private def pairs(hash : Hash(String, Array(String))) : Hash(String, Array(String))
      result = {} of String => Array(String)
      hash.each do |snapshot, clones|
        visible = clones.select { |clone| @policy.within?(clone) }
        result[snapshot] = visible unless visible.empty?
      end
      result
    end

    # Runs *body* and maps libzfs failures to the declared errors (the
    # libzfs message only goes to the log: it can name datasets and paths
    # outside the prefix).
    private def guarded(operation : String, name : String, busy : Bool = false, &)
      yield
    rescue ::FreeBSD::ZFS::NotFoundError
      # What only describes the client's request is not logged: a lookup
      # that can fail is routine.
      raise Api::NotFound.new(name: name)
    rescue ::FreeBSD::ZFS::ExistsError
      raise busy ? Api::Busy.new(name: name) : Api::Exists.new(name: name)
    rescue ex : ::FreeBSD::ZFS::BusyError
      log(operation, name, ex)
      raise Api::Busy.new(name: name)
    rescue ::FreeBSD::ZFS::InvalidError | ::FreeBSD::ZFS::TypeMismatchError
      raise Api::Invalid.new(reason: "rejected")
    rescue ex : ::FreeBSD::ZFS::Error
      log(operation, name, ex)
      raise Api::Failed.new(operation: operation)
    end

    private def log(operation : String, name : String, ex : Exception) : Nil
      STDERR.puts "zfs service: #{operation} #{name}: #{ex.class}: #{ex.message}"
    end
  end
end
