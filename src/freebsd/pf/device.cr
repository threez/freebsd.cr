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

  # Closes the process-wide `/dev/pf` descriptor. The next call opens it
  # again. Useful before dropping privileges.
  def self.close : Nil
    @@device_lock.synchronize do
      if fd = @@fd
        LibC.close(fd)
        @@fd = nil
      end
    end
  end

  # :nodoc:
  def self.device_fd : Int32
    {% unless flag?(:freebsd) %}
      raise UnsupportedPlatformError.new
    {% end %}
    @@device_lock.synchronize do
      @@fd ||= begin
        fd = LibC.open(DEVICE, LibC::O_RDWR | LibC::O_CLOEXEC)
        if fd < 0
          errno = Errno.value
          raise SystemError.new("open #{DEVICE}", "open #{DEVICE}: #{errno.message} (is pf.ko loaded?)", errno) if errno.enoent?
          raise Error.from_errno("open #{DEVICE}", errno)
        end
        fd
      end
    end
  end

  # :nodoc:
  # Runs one ioctl, retrying on EINTR. Returns the errno on failure when
  # `allow` contains it, raises otherwise.
  def self.ioctl(op : String, request : UInt64, arg : Pointer?, allow : Enumerable(Errno)? = nil) : Errno?
    fd = device_fd
    loop do
      result = arg ? LibPF.ioctl(fd, request, arg) : LibPF.ioctl(fd, request)
      return if result == 0
      errno = Errno.value
      next if errno.eintr?
      return errno if allow.try(&.includes?(errno))
      raise Error.from_errno(op, errno)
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
  def self.read_name(chars : UInt8*, capacity : Int) : String
    length = 0
    while length < capacity && chars[length] != 0
      length += 1
    end
    String.new(chars, length)
  end
end
