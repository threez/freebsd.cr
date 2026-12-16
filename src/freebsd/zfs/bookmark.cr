module FreeBSD::ZFS
  # A bookmark (`pool/fs#mark`): the point in time of a snapshot, kept
  # after the snapshot is destroyed, as the source of incremental sends
  # (`Snapshot#send(io, from: "#mark")`). Takes no space.
  #
  # ```
  # snap = fs.snapshot("daily")
  # mark = snap.bookmark("daily") # tank/www#daily
  # snap.destroy
  # newer.send(io, from: mark.name) # incremental from the bookmark
  # fs.bookmarks                    # => [#<Bookmark tank/www#daily>]
  # mark.destroy
  # ```
  struct Bookmark
    # The full name, `pool/fs#mark`.
    getter name : String
    # The guid of the snapshot it was made from.
    getter guid : UInt64
    # The txg the snapshot was created in.
    getter createtxg : UInt64
    # When the snapshot was created.
    getter created_at : Time

    def initialize(@name : String, @guid : UInt64, @createtxg : UInt64, @created_at : Time)
    end

    # The dataset part of the name (`pool/fs`).
    def dataset_name : String
      name.partition('#')[0]
    end

    # The part after `#`.
    def short_name : String
      name.partition('#')[2]
    end

    # Destroys the bookmark (`zfs destroy pool/fs#mark`).
    def destroy : Nil
      ZFS.destroy_bookmarks([name])
    end

    def to_s(io : IO) : Nil
      io << name
    end

    def inspect(io : IO) : Nil
      io << "#<FreeBSD::ZFS::Bookmark " << name << '>'
    end
  end

  # Creates bookmarks atomically (`zfs bookmark`): each key is the new
  # bookmark (`pool/fs#mark`), each value the snapshot (`pool/fs@snap`) or
  # an existing bookmark to copy. All must be in the same pool.
  def self.bookmark(bookmarks : Hash(String, String)) : Array(Bookmark)
    {% if flag?(:freebsd) %}
      return [] of Bookmark if bookmarks.empty?
      bookmarks.each_key do |name|
        raise InvalidError.new("lzc_bookmark", "cannot create bookmark '#{name}': not a bookmark name") unless name.includes?('#')
      end
      lzc("lzc_bookmark", bookmarks.keys.first, NvList.strings(bookmarks)) do |nvl, errlist|
        LibZfsCore.lzc_bookmark(nvl, errlist)
      end
      bookmarks.keys.map { |name| bookmark!(name) }
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # Creates bookmark *name* (`pool/fs#mark`) of *source* (a snapshot or a
  # bookmark).
  def self.bookmark(name : String, source : String) : Bookmark
    bookmark({name => source}).first
  end

  # The bookmark *name* (`pool/fs#mark`). Raises `NotFoundError`.
  def self.bookmark!(name : String) : Bookmark
    dataset, _, short = name.partition('#')
    bookmarks(dataset).find { |mark| mark.short_name == short } ||
      raise NotFoundError.new("lzc_get_bookmarks", "cannot open '#{name}': bookmark does not exist")
  end

  # The bookmarks of filesystem or volume *dataset* (`zfs list -t bookmark`),
  # sorted by creation txg.
  def self.bookmarks(dataset : String) : Array(Bookmark)
    {% if flag?(:freebsd) %}
      props = NvList.new
      result = [] of Bookmark
      begin
        {"guid", "createtxg", "creation"}.each { |prop| props.add_flag(prop) }
        outnvl = LibNvpair::Nvlist.null
        ret = with_handle { LibZfsCore.lzc_get_bookmarks(dataset, props.ptr, pointerof(outnvl)) }
        raise Error.from_errno("lzc_get_bookmarks", Errno.new(ret), dataset) unless ret == 0
        marks = NvList.new(outnvl, true)
        begin
          marks.to_h.each do |short, values|
            values = values.as(Hash(String, NvValue))
            prop = ->(key : String) { values[key]?.as?(Hash(String, NvValue)).try(&.["value"]?).as?(UInt64) || 0_u64 }
            result << Bookmark.new("#{dataset}##{short}", prop.call("guid"), prop.call("createtxg"),
              Time.unix(prop.call("creation").to_i64))
          end
        ensure
          marks.free
        end
      ensure
        props.free
      end
      result.sort_by!(&.createtxg)
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # Destroys bookmarks (`pool/fs#mark`, all in one pool) atomically.
  # Missing bookmarks are ignored, as the kernel does.
  def self.destroy_bookmarks(names : Enumerable(String)) : Nil
    {% if flag?(:freebsd) %}
      return if names.empty?
      nvl = NvList.new
      names.each { |name| nvl.add_flag(name) }
      lzc("lzc_destroy_bookmarks", names.first, nvl) do |list, errlist|
        LibZfsCore.lzc_destroy_bookmarks(list, errlist)
      end
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  {% if flag?(:freebsd) %}
    # Runs an lzc call that takes an nvlist and fills an error list, frees
    # both and raises for the first failed entry.
    private def self.lzc(op : String, subject : String, nvl : NvList, & : LibNvpair::Nvlist, LibNvpair::Nvlist* -> Int32) : Nil
      errlist = LibNvpair::Nvlist.null
      begin
        ret = with_handle { yield nvl.ptr, pointerof(errlist) }
        return if ret == 0
        unless errlist.null?
          errors = NvList.new(errlist, true)
          errlist = LibNvpair::Nvlist.null
          begin
            errors.to_h.each do |name, code|
              raise Error.from_errno(op, Errno.new(code.as(Int64).to_i32), name) if code.is_a?(Int64)
            end
          ensure
            errors.free
          end
        end
        raise Error.from_errno(op, Errno.new(ret), subject)
      ensure
        nvl.free
        LibNvpair.nvlist_free(errlist) unless errlist.null?
      end
    end
  {% end %}

  abstract class Dataset
    # The bookmarks of this filesystem or volume (see `ZFS.bookmarks`).
    def bookmarks : Array(Bookmark)
      ZFS.bookmarks(name)
    end
  end

  class Snapshot
    # Creates bookmark `#short_name` of this snapshot on its dataset
    # (`zfs bookmark pool/fs@snap pool/fs#short_name`).
    def bookmark(short_name : String) : Bookmark
      ZFS.bookmark("#{dataset_name}##{short_name}", name)
    end
  end
end
