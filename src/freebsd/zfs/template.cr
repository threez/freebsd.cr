module FreeBSD::ZFS
  # :nodoc:
  # Bytes for a size given as an integer or a zfs(8) size string.
  def self.size_bytes(size : Int | String) : UInt64
    if size.is_a?(Int)
      raise InvalidError.new("size", "negative size: #{size}") if size < 0
      size.to_u64
    else
      parse_size(size)
    end
  end

  # :nodoc:
  # Polls until *path* exists (device nodes appear asynchronously).
  def self.wait_for_path(path : String, timeout : Time::Span) : String
    deadline = Time.instant + timeout
    until File.exists?(path)
      raise TimeoutError.new("wait_device", "#{path} did not appear within #{timeout}") if Time.instant >= deadline
      sleep 20.milliseconds
    end
    path
  end

  # A golden-image volume: a sparse zvol (`volmode=dev`) filled once,
  # snapshotted (`@golden`) and cloned per machine.
  #
  # ```
  # tpl = FreeBSD::ZFS::Template.create("tank/tpl/debian", "20G") do |dev|
  #   File.open("debian.raw") { |img| IO.copy(img, dev) }
  # end
  # vm = tpl.clone("tank/vm/web1", size: "40G") # writable, grown, device ready
  # ```
  #
  # Clones pin the snapshot: see `Volume#dependents` and
  # `Volume#release_dependents` before removing a template that has clones.
  class Template
    DEFAULT_SNAPSHOT = "golden"

    getter name : String
    getter snapshot_name : String

    def initialize(@name : String, @snapshot_name : String = DEFAULT_SNAPSHOT)
    end

    # Opens an existing template; raises `NotFoundError` if the volume or
    # its snapshot is missing.
    def self.open(name : String, snapshot : String = DEFAULT_SNAPSHOT) : Template
      template = new(name, snapshot)
      template.snapshot.close
      template
    end

    # Creates the volume (sparse unless `sparse: false`, `volmode=dev`
    # unless given), yields its opened device for writing, then snapshots
    # it. The volume is destroyed again if anything fails.
    def self.create(name : String, size : Int | String, *, snapshot : String = DEFAULT_SNAPSHOT,
                    sparse : Bool = true, properties : Hash | NamedTuple | Properties? = nil,
                    & : File ->) : Template
      volume = ZFS.create_volume(name, size, sparse: sparse, properties: with_volmode(properties))
      begin
        volume.wait_device
        File.open(volume.device, "r+", blocking: true) do |dev| # zvol cdevs reject fcntl(F_SETFL)
          yield dev
          dev.flush
          dev.fsync
        end
        volume.snapshot(snapshot).close
      rescue ex
        begin
          volume.destroy(recursive: true)
        rescue Error
        end
        raise ex
      end
      volume.close
      new(name, snapshot)
    end

    # Like the block form, copying *source* (e.g. an image file) into the
    # volume.
    def self.create(name : String, size : Int | String, source : IO, *, snapshot : String = DEFAULT_SNAPSHOT,
                    sparse : Bool = true, properties : Hash | NamedTuple | Properties? = nil) : Template
      create(name, size, snapshot: snapshot, sparse: sparse, properties: properties) do |dev|
        IO.copy(source, dev)
      end
    end

    # :nodoc:
    def self.with_volmode(properties : Hash | NamedTuple | Properties?) : Hash(String, String)
      pairs = ZFS.property_pairs(properties).to_h
      pairs["volmode"] = "dev" unless pairs.has_key?("volmode")
      pairs
    end

    # The template volume. The caller owns (and should `close`) the result.
    def volume : Volume
      ZFS.volume(name)
    end

    # The template snapshot. The caller owns (and should `close`) the result.
    def snapshot : Snapshot
      ZFS.snapshot!("#{name}@#{snapshot_name}")
    end

    # Names of the volumes cloned from the template snapshot.
    def clones : Array(String)
      snap = snapshot
      begin
        snap.clones
      ensure
        snap.close
      end
    end

    # Clones the template to *target*, optionally growing it to *size*
    # (never smaller than the template: `InvalidError`), and waits for the
    # device node. The half-made clone is destroyed on failure.
    def clone(target : String, *, size : Int | String? = nil, parents : Bool = false,
              properties : Hash | NamedTuple | Properties? = nil) : Volume
      snap = snapshot
      begin
        if size
          origin = snap.dataset.as(Volume)
          if ZFS.size_bytes(size) < origin.size
            raise InvalidError.new("grow_to", "cannot shrink clone '#{target}' below the template size")
          end
        end
        volume = snap.clone(target, parents: parents, properties: Template.with_volmode(properties)).as(Volume)
      ensure
        snap.close
      end
      begin
        volume.grow_to(size) if size
        volume.wait_device
      rescue ex
        begin
          volume.destroy(recursive: true)
        rescue Error
        end
        raise ex
      end
      volume
    end

    # Destroys the template volume and its snapshots. Fails with
    # `BusyError` while clones exist; call `Volume#release_dependents`
    # first to keep them.
    def destroy : Nil
      volume.destroy(recursive: true)
    rescue ex : ExistsError
      # libzfs reports a snapshot that still has clones as EEXIST.
      raise BusyError.new("zfs_destroy", "cannot destroy template '#{name}': it has clones (#{ex.message})")
    end

    def exists? : Bool
      ZFS.exists?("#{name}@#{snapshot_name}", Kind::Snapshot)
    end
  end
end
