require "../../zfs"
require "./policy"

module FreeBSD::Services::ZfsFilesystem
  # The ZFS filesystem service: jail roots as clones of template snapshots. It wraps `FreeBSD::ZFS`
  # and runs as a root process without `cap_enter` (libzfs needs `/dev/zfs` and mounts).
  #
  # Every name is checked by the `Policy` before libzfs is touched, and apart from `clone`
  # (which only reads the template) every request needs the service's marker on the dataset. A filesystem is
  # never destroyed where it is used: `trash` moves it away first, `purge` destroys only there.
  #
  # ```
  # policy = FreeBSD::Services::ZfsFilesystem::Policy.new(prefix: "tank/jails", templates: "tank/templates",
  #   trash: "tank/trash", name: /[a-z][a-z0-9-]{0,30}/, max_quota: "100G", max_datasets: 500)
  # server = FreeBSD::Services::ZfsFilesystem::Server.new(policy)
  # ```
  class Server < Api::Handler
    getter policy : Policy

    def initialize(@policy : Policy = Policy.new)
      @lock = Mutex.new # one change at a time: the limit is checked against a stable count
    end

    def clone(template : String, name : String, quota : String) : String
      snapshot = @policy.template!(template)
      target = @policy.dataset!(name)
      bytes = @policy.quota!(quota)
      changing("clone", name) do
        @policy.room!(count)
        opened(::FreeBSD::ZFS.snapshot!(snapshot)) do |snap|
          # A volume has snapshots too; its clone would be no filesystem.
          opened(::FreeBSD::ZFS.open(snap.dataset_name)) { |origin| filesystem!(origin) }
          clone = snap.clone(target, mount: false, properties: {MANAGED_PROPERTY => MANAGED_VALUE, "quota" => bytes.to_s})
          opened(clone) do |dataset|
            begin
              ::FreeBSD::ZFS.automount(dataset)
            rescue ex
              dataset.destroy rescue nil # not usable: no half-made filesystem
              raise ex
            end
            filesystem!(dataset).mounted_at || ""
          end
        end
      end
    end

    def set_quota(name : String, quota : String) : Nil
      dataset = @policy.dataset!(name)
      raise Api::Invalid.new(reason: "quota") if quota.empty?
      bytes = @policy.quota!(quota)
      changing("set_quota", name) do
        managed(dataset, &.set("quota", bytes.to_s))
      end
      nil
    end

    def snapshot(name : String, snapshot : String) : Nil
      dataset = @policy.dataset!(name)
      snapshot = @policy.snapshot!(snapshot)
      changing("snapshot", "#{name}@#{snapshot}") do
        managed(dataset) { }
        @policy.room!(count)
        ::FreeBSD::ZFS.snapshot("#{dataset}@#{snapshot}", properties: {MANAGED_PROPERTY => MANAGED_VALUE}).close
      end
      nil
    end

    def destroy_snapshot(name : String, snapshot : String) : Nil
      dataset = @policy.dataset!(name)
      snapshot = @policy.snapshot!(snapshot)
      changing("destroy_snapshot", "#{name}@#{snapshot}") do
        managed(dataset) { }
        opened(::FreeBSD::ZFS.snapshot!("#{dataset}@#{snapshot}")) do |snap|
          raise Api::Denied.new(reason: "unmanaged") unless managed?(snap)
          snap.destroy(defer: true)
        end
      end
      nil
    end

    def promote(name : String) : Nil
      dataset = @policy.dataset!(name)
      changing("promote", name) do
        managed(dataset) do |filesystem|
          origin = filesystem.origin || raise Api::Invalid.new(reason: "not a clone")
          source = origin.partition('@')[0]
          # Promoting a clone of a template would take the template's snapshots away from it.
          unless source.starts_with?("#{@policy.prefix}/") || source.starts_with?("#{@policy.trash}/")
            raise Api::Invalid.new(reason: "a clone of a template")
          end
          managed(source) { }
          filesystem.promote
        end
      end
      nil
    end

    def trash(name : String) : String
      dataset = @policy.dataset!(name)
      now = Time.utc
      trashed = @policy.trash_name(name, now, Random::Secure.hex(4))
      changing("trash", name) do
        managed(dataset) do |filesystem|
          # Not forced: a jail that still runs there keeps it.
          filesystem.unmount if filesystem.mounted?
          begin
            filesystem.rename("#{@policy.trash}/#{trashed}")
          rescue ex
            filesystem.mount rescue nil
            raise ex
          end
          filesystem.update({"canmount" => "noauto", DELETED_PROPERTY => now.to_unix.to_s})
        end
      end
      trashed
    end

    def purge(trashed : String) : Nil
      dataset = @policy.trashed!(trashed)
      changing("purge", trashed) do
        managed(dataset) do |filesystem|
          # `destroy` goes snapshot by snapshot: look for clones before the first one is gone.
          tree = ::FreeBSD::ZFS.list(dataset, snapshots: true)
          begin
            needed = tree.any? { |entry| entry.is_a?(::FreeBSD::ZFS::Snapshot) && !entry.clones.empty? }
            raise Api::Busy.new(name: trashed) if needed
          ensure
            tree.each(&.close)
          end
          filesystem.destroy(recursive: true)
        end
      end
      nil
    end

    def list : Array(Filesystem)
      @policy.configured!
      guarded("list", "") do
        entries(@policy.prefix) + entries(@policy.trash)
      end
    end

    def usage : Usage
      @policy.configured!
      guarded("usage", "") do
        opened(::FreeBSD::ZFS.open(@policy.prefix)) { |dataset| Usage.new(dataset.used, dataset.available) }
      end
    end

    # ---- internals ----

    # The service's filesystems right below *parent*.
    private def entries(parent : String) : Array(Filesystem)
      opened(::FreeBSD::ZFS.filesystem(parent)) do |container|
        children = container.children
        begin
          children.compact_map do |child|
            next unless child.is_a?(::FreeBSD::ZFS::Filesystem) && managed?(child)
            deleted = child.user_properties[DELETED_PROPERTY]?.try(&.value.to_i64?) || 0_i64
            Filesystem.new(child.name.lchop("#{parent}/"), child.origin || "", child.int("quota"), child.used,
              child.referenced, child.mounted_at || "", deleted)
          end
        ensure
          children.each(&.close)
        end
      end
    end

    # Filesystems and snapshots below the prefix and in the trash.
    private def count : Int32
      roots = [@policy.prefix]
      roots << @policy.trash unless @policy.trash.starts_with?("#{@policy.prefix}/")
      roots.sum do |root|
        datasets = ::FreeBSD::ZFS.list(root, snapshots: true)
        begin
          datasets.count { |dataset| dataset.name != @policy.prefix && dataset.name != @policy.trash }
        ensure
          datasets.each(&.close)
        end
      end
    end

    private def managed?(dataset : ::FreeBSD::ZFS::Dataset) : Bool
      property = dataset.user_properties[MANAGED_PROPERTY]?
      !property.nil? && property.local? && property.value == MANAGED_VALUE
    end

    private def filesystem!(dataset : ::FreeBSD::ZFS::Dataset) : ::FreeBSD::ZFS::Filesystem
      dataset.as?(::FreeBSD::ZFS::Filesystem) || raise Api::Denied.new(reason: "kind")
    end

    # Yields the dataset and closes it.
    private def opened(dataset : T, &) forall T
      yield dataset
    ensure
      dataset.close
    end

    # Yields the filesystem *name* if the service made it.
    private def managed(name : String, &)
      opened(::FreeBSD::ZFS.open(name)) do |dataset|
        filesystem = filesystem!(dataset)
        raise Api::Denied.new(reason: "unmanaged") unless managed?(filesystem)
        yield filesystem
      end
    end

    private def changing(operation : String, name : String, &)
      @lock.synchronize { guarded(operation, name) { yield } }
    end

    # Maps libzfs failures to the declared errors; libzfs's own message (it names
    # datasets the client does not know) only goes to the log.
    private def guarded(operation : String, name : String, &)
      yield
    rescue ::FreeBSD::ZFS::NotFoundError
      raise Api::NotFound.new(name: name)
    rescue ::FreeBSD::ZFS::ExistsError
      raise Api::Exists.new(name: name)
    rescue ::FreeBSD::ZFS::BusyError
      raise Api::Busy.new(name: name)
    rescue ex : ::FreeBSD::ZFS::Error
      STDERR.puts "zfs filesystem service: #{operation} #{name}: #{ex.class}: #{ex.message}"
      raise Api::Failed.new(operation: operation)
    end
  end
end
