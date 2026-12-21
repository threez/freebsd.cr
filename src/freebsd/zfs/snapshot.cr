module FreeBSD::ZFS
  # A read-only, point-in-time snapshot (`pool/fs@name`).
  class Snapshot < Dataset
    def kind : Kind
      Kind::Snapshot
    end

    # The name of the filesystem or volume the snapshot belongs to.
    def dataset_name : String
      name.split('@', 2).first
    end

    # The part after the `@`.
    def snapshot_name : String
      name.split('@', 2).last
    end

    # The filesystem or volume the snapshot belongs to.
    def dataset : Dataset
      ZFS.open(dataset_name)
    end

    def parent : Dataset?
      dataset
    end

    # Rolls the snapshot's dataset back to it (see `Container#rollback`).
    def rollback(*, destroy_newer : Bool = false, force : Bool = false) : self
      dataset.as(Container).rollback(self, destroy_newer: destroy_newer, force: force)
      self
    end

    # Creates a writable clone of the snapshot at *target* (`zfs clone`),
    # mounting it when it is a filesystem with `canmount=on`.
    #
    # ```
    # test = snap.clone("tank/www-test") { mountpoint "/www-test" }
    # ```
    def clone(target : String, *, parents : Bool = false, mount : Bool = true,
              properties : Hash | NamedTuple | Properties? = nil) : Dataset
      {% if flag?(:freebsd) %}
        ZFS.check_no_nul!(target)
        pairs = ZFS.property_pairs(properties)
        nvl = pairs.empty? ? nil : NvList.strings(pairs)
        begin
          ZFS.with_handle do |hdl|
            ZFS.check("zfs_create_ancestors", hdl, LibZFS.zfs_create_ancestors(hdl, target)) if parents
            ZFS.check("zfs_clone", hdl, LibZFS.zfs_clone(handle, target, nvl.try(&.ptr) || LibNvpair::Nvlist.null))
          end
        ensure
          nvl.try &.free
        end
        ZFS.open(target).tap { |ds| ZFS.automount(ds) if mount }
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # :ditto:
    def clone(target : String, *, parents : Bool = false, mount : Bool = true, &) : Dataset
      props = Properties.new
      with props yield props
      clone(target, parents: parents, mount: mount, properties: props)
    end

    # True when the snapshot was destroyed with `defer: true` but is still
    # pinned by a clone or a hold (`defer_destroy=on`). It goes away on its
    # own once the last clone or hold is gone.
    def pending_delete? : Bool
      int("defer_destroy") != 0
    end

    # Datasets cloned from this snapshot.
    def clones : Array(String)
      (get("clones") || "").split(',', remove_empty: true)
    end

    # Places a hold named *tag* on the snapshot (`zfs hold`): it cannot be
    # destroyed until every hold is released. `recursive: true` holds the
    # same-named snapshot of all descendants too.
    def hold(tag : String, *, recursive : Bool = false) : self
      {% if flag?(:freebsd) %}
        ZFS.check_no_nul!(tag, "hold tag")
        owner = dataset
        begin
          ZFS.with_handle do |hdl|
            ZFS.check("zfs_hold", hdl, LibZFS.zfs_hold(owner.handle, snapshot_name, tag, recursive ? 1 : 0, -1))
          end
        ensure
          owner.close
        end
        reload
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # Removes hold *tag* (`zfs release`).
    def release(tag : String, *, recursive : Bool = false) : self
      {% if flag?(:freebsd) %}
        ZFS.check_no_nul!(tag, "hold tag")
        owner = dataset
        begin
          ZFS.with_handle do |hdl|
            ZFS.check("zfs_release", hdl, LibZFS.zfs_release(owner.handle, snapshot_name, tag, recursive ? 1 : 0))
          end
        ensure
          owner.close
        end
        # A release can let a deferred destroy complete.
        begin
          reload
        rescue NotFoundError
          close
          self
        end
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # The holds on the snapshot: tag => time the hold was placed
    # (`zfs holds`).
    def holds : Hash(String, Time)
      {% if flag?(:freebsd) %}
        ZFS.with_handle do |hdl|
          ptr = LibNvpair::Nvlist.null
          ZFS.check("zfs_get_holds", hdl, LibZFS.zfs_get_holds(handle, pointerof(ptr)))
          nvl = NvList.new(ptr, true)
          result = {} of String => Time
          begin
            nvl.each { |tag, value| result[tag] = Time.unix(value.as(UInt64).to_i64) if value.is_a?(UInt64) }
          ensure
            nvl.free
          end
          result
        end
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # Number of user holds.
    def hold_count : Int32
      int("userrefs").to_i32
    end

    # Writes a send stream of the snapshot to *io* (`zfs send`). With
    # *from* (an earlier snapshot of the same dataset, or a bookmark name
    # `pool/fs#mark`), the stream is incremental (`zfs send -i`).
    #
    # *io* must be backed by a file descriptor (a `File`, a pipe, a socket):
    # the kernel writes the stream directly to it. The call blocks the
    # calling thread until the stream is complete. The other flags map to
    # `zfs send -L` (`large_blocks`), `-e` (`embed`), `-c` (`compressed`)
    # and `-w` (`raw`, for encrypted datasets).
    #
    # ```
    # File.open("/backup/www.zfs", "w") { |f| snap.send(f) }
    # File.open("/backup/www-incr.zfs", "w") { |f| newer.send(f, from: snap) }
    # ```
    def send(io : IO::FileDescriptor | Socket, *, from : Snapshot | String? = nil,
             large_blocks : Bool = false, embed : Bool = false, compressed : Bool = false,
             raw : Bool = false) : Nil
      {% if flag?(:freebsd) %}
        from_name = case from
                    when Snapshot then from.name
                    when String   then from.starts_with?('@') || from.starts_with?('#') ? "#{dataset_name}#{from}" : from
                    end
        flags = LibZFS::Sendflags.new
        flags.largeblock = large_blocks ? 1 : 0
        flags.embed_data = embed ? 1 : 0
        flags.compress = compressed ? 1 : 0
        flags.raw = raw ? 1 : 0
        io.flush
        ZFS.blocking(io) do |fd|
          ZFS.with_handle do |hdl|
            ret = LibZFS.zfs_send_one(handle, ZFS.cstr(from_name), fd, pointerof(flags), Pointer(LibC::Char).null)
            ZFS.check("zfs_send", hdl, ret)
          end
        end
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end
  end
end
