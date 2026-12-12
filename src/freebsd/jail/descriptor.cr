module FreeBSD::Jail
  # A jail descriptor (FreeBSD 15+): a file descriptor tied to one jail.
  #
  # Unlike a jid, a descriptor can never refer to a different jail that later
  # reuses the same id. An *owning* descriptor also removes its jail when it
  # is closed, which ties the jail's lifetime to a Crystal object or block
  # (see `Jail.with`).
  #
  # Descriptors are close-on-exec, so commands started with `Handle#spawn`
  # never inherit one. Normally used through a `Handle` (`Jail.open`,
  # `Jail.create(..., descriptor: true)`), which routes every operation
  # through the descriptor.
  class Descriptor
    getter fd : Int32
    getter? owning : Bool
    getter? closed : Bool = false

    def initialize(@fd : Int32, @owning : Bool)
      {% if flag?(:freebsd) %}
        LibC.fcntl(@fd, LibC::F_SETFD, LibC::FD_CLOEXEC)
      {% end %}
    end

    # Closes the descriptor. For an owning descriptor this removes the jail
    # and kills its processes. Idempotent.
    def close : Nil
      return if @closed
      @closed = true
      LibC.close(@fd)
    end

    # :nodoc:
    def check_open! : Nil
      raise Error.new("desc", "jail descriptor is closed", Errno::EBADF) if @closed
    end

    def finalize
      close
    end

    def to_s(io : IO) : Nil
      io << "#<FreeBSD::Jail::Descriptor fd=" << @fd
      io << " owning" if @owning
      io << " closed" if @closed
      io << '>'
    end

    def inspect(io : IO) : Nil
      to_s(io)
    end
  end
end
