module FreeBSD::PF
  # Path of the pf control device.
  DEVICE = "/dev/pf"

  @@fd : Int32? = nil
  @@device_lock = Mutex.new(:reentrant)

  # True when the pf control device exists, i.e. pf.ko is loaded (it can
  # still be closed to the caller: only root may open it).
  def self.available? : Bool
    {% if flag?(:freebsd) %}
      File.exists?(DEVICE)
    {% else %}
      false
    {% end %}
  end

  # No-op, kept for compatibility. There is no long-lived `/dev/pf`
  # descriptor any more: every operation opens the device (`O_CLOEXEC`) and
  # closes it again, so nothing survives a privilege drop or is inherited by
  # a forked worker.
  def self.close : Nil
  end

  # Runs the block with one open `/dev/pf` descriptor and closes it
  # afterwards. Operations inside the block (also nested calls to
  # `with_device`) share that descriptor, so use it to batch many calls and
  # save the open/close pairs. A transaction (`PF.load`) always holds one
  # descriptor for its whole duration. The device is only held while the
  # block runs; other fibers that need pf wait for it.
  def self.with_device(& : Int32 -> T) : T forall T
    {% unless flag?(:freebsd) %}
      raise UnsupportedPlatformError.new
    {% end %}
    @@device_lock.synchronize do
      if fd = @@fd
        return yield fd
      end
      fd = open_device
      @@fd = fd
      begin
        yield fd
      ensure
        @@fd = nil
        LibC.close(fd)
      end
    end
  end

  private def self.open_device : Int32
    fd = LibC.open(DEVICE, LibC::O_RDWR | LibC::O_CLOEXEC)
    if fd < 0
      errno = Errno.value
      raise SystemError.new("open #{DEVICE}", "open #{DEVICE}: #{errno.message} (is pf.ko loaded?)", errno) if errno.enoent?
      raise Error.from_errno("open #{DEVICE}", errno)
    end
    fd
  end

  # :nodoc:
  # Runs one ioctl on the current (or a fresh, short-lived) descriptor,
  # retrying on EINTR. Returns the errno on failure when
  # `allow` contains it, raises otherwise.
  def self.ioctl(op : String, request : UInt64, arg : Pointer?, allow : Enumerable(Errno)? = nil) : Errno?
    with_device do |device|
      loop do
        result = arg ? LibPF.ioctl(device, request, arg) : LibPF.ioctl(device, request)
        break if result == 0
        errno = Errno.value
        next if errno.eintr?
        break errno if allow.try(&.includes?(errno))
        raise Error.from_errno(op, errno)
      end
    end
  end

  # :nodoc:
  # Sends `input` (packed) with an nvlist ioctl and yields the kernel's
  # reply. The reply buffer grows until the reply fits.
  def self.nv_ioctl(op : String, request : UInt64, input : NVList::Builder, & : NVList::PullParser -> T) : T forall T
    {% if flag?(:freebsd) %}
      packed_size = LibC::SizeT.new(0)
      packed = LibNv.nvlist_pack(input.to_unsafe, pointerof(packed_size))
      raise SystemError.new(op, "#{op}: nvlist_pack failed") if packed.null?
      begin
        capacity = Math.max(packed_size.to_i, 16384)
        loop do
          buffer = Bytes.new(capacity)
          buffer.copy_from(packed.as(UInt8*), packed_size)
          nv = LibPF::PfiocNv.new
          nv.data = buffer.to_unsafe.as(Void*)
          nv.len = packed_size
          nv.size = capacity
          if ioctl(op, request, pointerof(nv), {Errno::ENOSPC})
            raise SystemError.new(op, "#{op}: reply too large") if capacity >= 64 * 1024 * 1024
            capacity *= 4
            next
          end
          reply = LibNv.nvlist_unpack(buffer.to_unsafe.as(Void*), nv.len, 0)
          raise SystemError.new(op, "#{op}: cannot unpack the kernel's reply") if reply.null?
          begin
            return yield NVList::PullParser.new(reply)
          ensure
            LibNv.nvlist_destroy(reply)
          end
        end
      ensure
        LibC.free(packed)
      end
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # :nodoc:
  # An nvlist ioctl whose reply is not needed.
  def self.nv_ioctl(op : String, request : UInt64, input : NVList::Builder) : Nil
    nv_ioctl(op, request, input) { nil }
  end

  # :nodoc:
  # Builds an nvlist with the block and closes it afterwards.
  def self.build_nv(& : NVList::Builder ->) : NVList::Builder
    builder = NVList::Builder.new
    yield builder
    builder
  end

  # :nodoc:
  # Copies `value` into a fixed-size C char array, raising when it does not
  # fit (with its terminating NUL).
  def self.copy_name(target : UInt8*, capacity : Int, value : String, what : String) : Nil
    if value.bytesize >= capacity
      raise InvalidError.new("name", "#{what} too long (max #{capacity - 1} bytes): #{value.inspect}")
    end
    if value.includes?('\0')
      raise InvalidError.new("name", "#{what} contains a NUL byte: #{value.inspect}")
    end
    target.clear(capacity)
    target.copy_from(value.to_unsafe, value.bytesize)
  end

  # :nodoc:
  # Raises `InvalidError` when `value` contains a NUL byte. The kernel and
  # libnv read C strings and stop at the NUL, so the value the caller checked
  # (its full `bytesize`) would differ from the one pf uses.
  def self.check_text!(value : String, what : String) : String
    if value.includes?('\0')
      raise InvalidError.new("name", "#{what} contains a NUL byte: #{value.inspect}")
    end
    value
  end

  # :nodoc:
  # Adds a string to an nvlist after `check_text!`.
  def self.nv_string(builder : NVList::Builder, key : String, value : String) : Nil
    check_text!(value, key)
    builder.string(key, value)
  end

  # :nodoc:
  # The reason `name` is not a usable anchor path, or nil. Anchor paths are
  # components separated by single '/'; empty, `.` and `..` components, a
  # leading '/' and NUL are refused, so a name cannot climb out of the
  # subtree it is meant for. `wildcard` allows a final `*` component
  # (`"myapp/*"`, anchor calls only); `allow_empty` accepts "" (the main
  # rule set).
  def self.anchor_problem(name : String, allow_empty : Bool = false, wildcard : Bool = false) : String?
    return allow_empty ? nil : "is empty" if name.empty?
    return "contains a NUL byte" if name.includes?('\0')
    return "is too long" if name.bytesize >= LibPF::MAXPATHLEN
    return "starts with '/'" if name.starts_with?('/')
    parts = name.split('/', remove_empty: false)
    parts.each_with_index do |part, index|
      reason = anchor_part_problem(part, wildcard && index == parts.size - 1)
      return reason if reason
    end
    nil
  end

  private def self.anchor_part_problem(part : String, wildcard_ok : Bool) : String?
    return "has an empty component" if part.empty?
    return "has a '#{part}' component" if part == "." || part == ".."
    "has a '*' inside the path" if part.includes?('*') && !(wildcard_ok && part == "*")
  end

  # :nodoc:
  # Raises `InvalidError` for an anchor path `anchor_problem` refuses.
  def self.check_anchor!(name : String, allow_empty : Bool = false, wildcard : Bool = false) : String
    if reason = anchor_problem(name, allow_empty, wildcard)
      raise InvalidError.new("anchor", "anchor #{name.inspect} #{reason}")
    end
    name
  end

  # Upper bound for the buffers sized from kernel-reported counts.
  MAX_FETCH_BYTES = 256_i64 * 1024 * 1024
  # How often a fetch retries while the kernel list keeps growing.
  MAX_FETCH_ROUNDS = 8

  # :nodoc:
  # The next capacity for a list fetch that came back too small, or raises
  # `SystemError` when it would pass `MAX_FETCH_BYTES` or the round limit.
  def self.grow_capacity(op : String, reported : Int, element_size : Int, round : Int) : Int32
    capacity = reported.to_i64 + 16
    if round >= MAX_FETCH_ROUNDS || capacity * element_size > MAX_FETCH_BYTES
      raise SystemError.new(op, "#{op}: the list is too large or keeps growing (#{reported} entries)")
    end
    capacity.to_i32
  end

  # :nodoc:
  # Serializes the non-reentrant `getproto*`/`getserv*` lookups, which return
  # pointers into static buffers.
  def self.netdb_lock : Mutex
    @@netdb_lock
  end

  @@netdb_lock = Mutex.new

  # :nodoc:
  def self.read_name(chars : UInt8*, capacity : Int) : String
    length = 0
    while length < capacity && chars[length] != 0
      length += 1
    end
    String.new(chars, length)
  end
end
