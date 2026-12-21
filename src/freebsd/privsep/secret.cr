require "./lib_privsep"
require "./errors"
require "../nvlist"

module FreeBSD::Privsep
  # A buffer for secret material (keys, tokens) that tries hard not to leak.
  #
  # * lives in its own anonymous `mmap` region, outside the GC heap, so the
  #   collector never copies or scans it;
  # * `mlock`ed (best effort — see `#locked?`, or `require_lock: true` to
  #   refuse a secret that cannot be locked) so it is never written to swap;
  # * `madvise(MADV_NOCORE)` so it is excluded from core dumps (failure raises);
  # * `minherit(INHERIT_NONE)` so a later `fork` does not map it in the child
  #   (failure raises);
  # * wiped with `explicit_bzero` on `#close` (and on finalize);
  # * `#inspect` / `#to_s` print `[SECRET]`, so logging or `p!` never shows it.
  #
  # Access the bytes only inside `#use`; anything you copy out of the block
  # (into a `String`, a `Bytes` on the GC heap, an exception message) is no
  # longer protected. Prefer APIs that take the slice directly.
  #
  # `Secret` is refused by `Privsep.service` signatures unless the rpc is
  # declared with `allow_secret: true`: secrets should stay in the process
  # that owns them, and only the *results* of using them cross the wire.
  #
  # ```
  # key = FreeBSD::Privsep::Secret.read(File.open("/etc/kms/key"), 32)
  # mac = key.use { |k| OpenSSL::HMAC.digest(:sha256, k, data) }
  # key.close # wiped
  # ```
  class Secret
    getter size : Int32
    getter? locked : Bool = false
    @ptr = Pointer(UInt8).null
    @map_size = 0
    @closed = false

    # Allocate a zero-filled secret of `size` bytes. `madvise(NOCORE)` and
    # `minherit(NONE)` must succeed or this raises (the region is unmapped
    # again): a secret that a fork would copy or a core dump would include is
    # refused. `mlock` is best effort unless `require_lock: true`.
    def initialize(size : Int, *, require_lock : Bool = false)
      raise ArgumentError.new("secret size must be positive") unless size > 0
      @size = size.to_i32
      {% if flag?(:freebsd) || flag?(:dragonfly) %}
        page = LibC.sysconf(LibC::SC_PAGESIZE).to_i32
        @map_size = ((@size + page - 1) // page) * page
        mem = LibC.mmap(nil, @map_size, LibC::PROT_READ | LibC::PROT_WRITE,
          LibC::MAP_ANON | LibC::MAP_PRIVATE, -1, 0)
        raise ::FreeBSD::Capsicum::Error.from_errno("mmap") if mem == LibC::MAP_FAILED
        @ptr = mem.as(UInt8*)
        @locked = LibPrivsep.mlock(mem, @map_size) == 0
        problem = if LibC.madvise(mem, @map_size, LibPrivsep::MADV_NOCORE) != 0
                    "madvise(MADV_NOCORE)"
                  elsif LibPrivsep.minherit(mem, @map_size, LibPrivsep::INHERIT_NONE) != 0
                    "minherit(INHERIT_NONE)"
                  elsif require_lock && !@locked
                    "mlock"
                  end
        if problem
          error = ::FreeBSD::Capsicum::Error.from_errno(problem)
          LibPrivsep.munlock(mem, @map_size) if @locked
          LibC.munmap(mem, @map_size)
          @closed = true
          raise error
        end
      {% else %}
        raise ::FreeBSD::Capsicum::UnsupportedPlatformError.new
      {% end %}
    end

    # Copy `bytes` into a new secret, then wipe `bytes` (pass
    # `wipe_source: false` to keep it).
    def self.new(bytes : Bytes, *, wipe_source : Bool = true) : self
      secret = new(bytes.size)
      secret.use_mutable { |dst| bytes.copy_to(dst) }
      LibPrivsep.explicit_bzero(bytes.to_unsafe, bytes.size) if wipe_source && !bytes.read_only?
      secret
    end

    # Read exactly `size` bytes from `io` straight into secret memory. A
    # buffered `io` (a `File`) has its read buffering switched off for the
    # call, otherwise a short read would pass through the IO's heap buffer,
    # which is never wiped. Bytes the `io` had already buffered before the
    # call stay in that heap buffer (Crystal gives no way to inspect or wipe
    # it): pass a fresh `io`. Anything that is a `String` or a Crystal IO
    # buffer cannot be wiped; keep key material in `Secret`/`Bytes`.
    def self.read(io : IO, size : Int) : self
      secret = new(size)
      buffering = io.is_a?(IO::Buffered) ? io.read_buffering? : false
      io.read_buffering = false if io.is_a?(IO::Buffered)
      begin
        secret.use_mutable { |dst| io.read_fully(dst) }
      rescue ex
        secret.close
        raise ex
      ensure
        io.read_buffering = buffering if io.is_a?(IO::Buffered)
      end
      secret
    end

    # Yield a read-only view of the secret bytes.
    def use(& : Bytes -> T) : T forall T
      check_open!
      yield Bytes.new(@ptr, @size, read_only: true)
    end

    # Yield a writable view of the secret bytes (to fill or rotate it).
    def use_mutable(& : Bytes -> T) : T forall T
      check_open!
      yield Bytes.new(@ptr, @size)
    end

    # Wipe and unmap. Safe to call more than once.
    def close : Nil
      return if @closed
      @closed = true
      {% if flag?(:freebsd) || flag?(:dragonfly) %}
        LibPrivsep.explicit_bzero(@ptr.as(Void*), @map_size)
        LibPrivsep.munlock(@ptr.as(Void*), @map_size) if @locked
        LibC.munmap(@ptr.as(Void*), @map_size)
      {% end %}
    end

    def closed? : Bool
      @closed
    end

    def finalize
      close
    end

    def inspect(io : IO) : Nil
      io << "[SECRET]"
    end

    def to_s(io : IO) : Nil
      io << "[SECRET]"
    end

    # :nodoc:
    # Wire encoding, reachable only through an rpc declared
    # `allow_secret: true`.
    def to_nvlist(builder : ::FreeBSD::NVList::Builder, key : String) : Nil
      use { |bytes| builder.nvlist(key, &.binary("secret", bytes)) }
    end

    # :nodoc:
    # Wire decoding (see `#to_nvlist`). The transient heap copy made by the
    # parser is wiped once copied into secret memory. Remaining copies the
    # code cannot reach: libnv's own unpacked nvlist (freed, not zeroed, by
    # `nvlist_destroy`).
    def self.new(pull : ::FreeBSD::NVList::PullParser) : self
      new(pull.read_binary("secret"))
    end

    private def check_open! : Nil
      raise Error.new("secret is closed") if @closed
    end
  end
end
