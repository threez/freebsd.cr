module FreeBSD::ACL
  # An ACL: an ordered list of entries of one brand. NFSv4 entries are
  # evaluated in order, so order matters there; POSIX.1e ACLs are
  # canonical (the kernel wants them sorted: user_obj, users, group_obj,
  # groups, mask, other) and `#to_text` / `ACL.set` sort for you through
  # libc.
  class List
    include Enumerable(Entry)

    getter brand : Brand
    getter entries : Array(Entry)

    def initialize(@entries : Array(Entry) = [] of Entry, brand : Brand? = nil)
      @brand = brand || infer_brand
    end

    # :nodoc:
    protected def infer_brand : Brand
      return Brand::Unknown if @entries.empty?
      @entries.any?(&.nfs4?) ? Brand::Nfs4 : Brand::Posix
    end

    def each(& : Entry ->) : Nil
      @entries.each { |entry| yield entry }
    end

    def size : Int32
      @entries.size
    end

    # Appends *entry*.
    def <<(entry : Entry) : self
      @entries << entry
      @brand = infer_brand if @brand.unknown?
      self
    end

    # The first entry with this tag (and id for `User` and `Group`).
    def find_entry(tag : Tag, id : Int | UInt32? = nil) : Entry?
      wanted = id.try(&.to_u32)
      @entries.find { |entry| entry.tag == tag && (wanted.nil? || entry.id == wanted) }
    end

    def ==(other : List) : Bool
      entries == other.entries
    end

    # The text form, as getfacl(1) writes it: for NFSv4 the compact form
    # (`owner@:rw-p--aARWcCos:-------:allow`) or, with *verbose*, the
    # long permission names; for POSIX.1e `user::rw-,group::r--`. IDs
    # are resolved to names unless *numeric_ids*; *append_id* writes both.
    # Raises `InvalidError` for an ACL libc cannot format.
    def to_text(*, verbose : Bool = false, numeric_ids : Bool = false, append_id : Bool = false) : String
      {% if flag?(:freebsd) %}
        flags = 0
        flags |= LibACL::ACL_TEXT_VERBOSE if verbose
        flags |= LibACL::ACL_TEXT_NUMERIC_IDS if numeric_ids
        flags |= LibACL::ACL_TEXT_APPEND_ID if append_id
        Native.with_handle(self) do |handle|
          text = LibACL.acl_to_text_np(handle, Pointer(LibC::SSizeT).null, flags)
          raise Error.from_errno("acl_to_text_np", "") if text.null?
          begin
            String.new(text)
          ensure
            LibACL.acl_free(text.as(Void*))
          end
        end
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    def to_s(io : IO) : Nil
      io << to_text
    end

    # True when libc considers a POSIX.1e ACL well formed (`acl_valid`):
    # the required entries are there, no duplicates, in canonical order.
    # libc cannot check NFSv4 ACLs (the kernel does when you set them, and
    # answers `InvalidError`): that raises `NotSupportedError`.
    def valid? : Bool
      {% if flag?(:freebsd) %}
        raise NotSupportedError.new("acl_valid", "acl_valid: libc cannot validate NFSv4 ACLs; set it and the kernel checks") if brand.nfs4?
        Native.with_handle(self) { |handle| LibACL.acl_valid(handle) == 0 }
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # True when the ACL says no more than the mode bits (`ls -l` shows it
    # all): three NFSv4 entries for owner, group and everyone, or the
    # three POSIX.1e base entries (`acl_is_trivial_np`).
    def trivial? : Bool
      {% if flag?(:freebsd) %}
        Native.with_handle(self) do |handle|
          trivial = 0
          raise Error.from_errno("acl_is_trivial_np", "") if LibACL.acl_is_trivial_np(handle, pointerof(trivial)) != 0
          trivial == 1
        end
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # The permission bits (`0o644`) of a POSIX.1e ACL that has only the
    # base entries, nil for one that says more (`acl_equiv_mode_np`).
    def mode : UInt32?
      {% if flag?(:freebsd) %}
        Native.with_handle(self) do |handle|
          mode = 0_u32
          LibACL.acl_equiv_mode_np(handle, pointerof(mode)) == 0 ? mode : nil
        end
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # The trivial ACL for this one (`acl_strip_np`): the extended entries
    # removed; with *recalculate_mask* the POSIX.1e mask recomputed.
    def strip(recalculate_mask : Bool = false) : List
      {% if flag?(:freebsd) %}
        Native.with_handle(self) do |handle|
          stripped = LibACL.acl_strip_np(handle, recalculate_mask ? 1 : 0)
          raise Error.from_errno("acl_strip_np", "") if stripped.null?
          Native.read_free(stripped)
        end
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # A POSIX.1e ACL with the mask entry set to the union of the group
    # class permissions (`acl_calc_mask`), as setfacl(1) does.
    def with_calculated_mask : List
      {% if flag?(:freebsd) %}
        Native.with_handle(self) do |handle|
          pointer = handle
          raise Error.from_errno("acl_calc_mask", "") if LibACL.acl_calc_mask(pointerof(pointer)) != 0
          Native.read(pointer)
        end
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end
  end

  # Conversion between `List` and libc's `acl_t` (see `LibACL`).
  # :nodoc:
  module Native
    {% if flag?(:freebsd) %}
      # Builds an `acl_t` for *list*, passes it to the block and frees it.
      def self.with_handle(list : List, &)
        raise InvalidError.new("acl", "an ACL has at most #{LibACL::ACL_MAX_ENTRIES} entries") if list.size > LibACL::ACL_MAX_ENTRIES
        handle = LibACL.acl_init(LibACL::ACL_MAX_ENTRIES)
        raise Error.from_errno("acl_init", "") if handle.null?
        begin
          acl = handle.as(LibACL::Acl*)
          natives = entry_pointer(acl)
          list.entries.each_with_index do |entry, index|
            native = natives + index
            native.value.tag = entry.tag.value
            native.value.id = entry.id || UNDEFINED_ID
            native.value.perm = entry.permissions.value
            native.value.entry_type = entry.type.try(&.value) || 0_u16
            native.value.flags = entry.flags.value
          end
          acl.value.cnt = list.size.to_u32
          handle.value.brand = list.brand.value
          yield handle
        ensure
          LibACL.acl_free(handle.as(Void*))
        end
      end

      # The `acl_entry` array of a `struct acl` (a pointer into it: reading
      # the field would copy all 254 entries).
      def self.entry_pointer(acl : LibACL::Acl*) : LibACL::AclEntry*
        (acl.as(UInt8*) + offsetof(LibACL::Acl, @entries)).as(LibACL::AclEntry*)
      end

      # Copies the entries out of *handle*.
      def self.read(handle : LibACL::AclT*) : List
        acl = handle.as(LibACL::Acl*)
        natives = entry_pointer(acl)
        # never trust the count beyond the 254 entries the struct holds
        count = {acl.value.cnt, LibACL::ACL_MAX_ENTRIES.to_u32}.min
        entries = Array(Entry).new(count.to_i)
        count.times do |index|
          native = natives[index]
          type = native.entry_type == 0 ? nil : EntryType.new(native.entry_type)
          tag = Tag.new(native.tag)
          # Only user and group entries have an id (libc leaves 0 behind
          # in the others when it parses text).
          id = tag.qualified? && native.id != UNDEFINED_ID ? native.id : nil
          entries << Entry.new(tag, Permission.new(native.perm), id, type, EntryFlags.new(native.flags))
        end
        List.new(entries, Brand.new(handle.value.brand))
      end

      # `read`, then frees the handle.
      def self.read_free(handle : LibACL::AclT*) : List
        read(handle)
      ensure
        LibACL.acl_free(handle.as(Void*))
      end
    {% end %}
  end
end
