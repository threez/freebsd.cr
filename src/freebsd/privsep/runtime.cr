require "./errors"
require "./lib_privsep"

module FreeBSD::Privsep
  # Process-wide privsep state.
  #
  # NOTE: like `Casper::Helper`, this state may be written from a
  # `Crystal.main_user_code` override *before* `__crystal_main` runs, i.e.
  # before non-trivial class-var initializers have executed. Every class var
  # here is therefore declared `nil` (a compile-time constant) and defaulted
  # in its accessor.
  @@process_name : String? = nil
  @@trap_handler : Proc(TrapEvent, Nil)? = nil
  @@peer_gone_handler : Proc(TrapEvent, Nil)? = nil

  @@restarting : Hash(String, Bool)? = nil

  # :nodoc:
  def self.mark_restarting(name : String, value : Bool) : Nil
    (@@restarting ||= {} of String => Bool)[name] = value
  end

  # True while the `restart:` process *name* is down and will be started again.
  def self.restarting?(name : String) : Bool
    @@restarting.try(&.[name]?) || false
  end

  # Zero `bytes` in a way the compiler cannot drop (`explicit_bzero(3)`).
  # Used on buffers that may have carried secret material. Read-only slices
  # are left alone.
  def self.wipe(bytes : Bytes) : Nil
    return if bytes.empty? || bytes.read_only?
    {% if flag?(:freebsd) || flag?(:dragonfly) %}
      LibPrivsep.explicit_bzero(bytes.to_unsafe.as(Void*), bytes.size)
    {% else %}
      bytes.fill(0_u8)
    {% end %}
  end

  # Name of the current process in the privsep graph: `"main"` for the root
  # process, the `process :name` of a child otherwise.
  def self.process_name : String
    @@process_name || "main"
  end

  # :nodoc:
  def self.process_name=(name : String?) : Nil
    @@process_name = name
  end

  # True in a child process of a privsep graph (anything but `main`).
  def self.child? : Bool
    !@@process_name.nil?
  end

  # Replace the trap action. The default logs the event to STDERR and exits
  # the process with status 70 (`EX_SOFTWARE`) — fail closed. Under a
  # `Sandbox.define` process graph the supervisor installs its own handler
  # (report to main, kill the group). Tests use this to observe traps.
  def self.on_trap(&block : TrapEvent ->) : Nil
    @@trap_handler = block
  end

  # Replace the action taken when a peer disconnects (EOF). The default does
  # nothing beyond failing that edge's pending calls with `PeerGoneError`; the
  # graph supervisor installs a fail-fast handler.
  def self.on_peer_gone(&block : TrapEvent ->) : Nil
    @@peer_gone_handler = block
  end

  # :nodoc:
  def self.reset_handlers : Nil
    @@trap_handler = nil
    @@peer_gone_handler = nil
  end

  # Report a trap. Called by the edge layer; normally does not return.
  def self.trap!(event : TrapEvent) : Nil
    if handler = @@trap_handler
      handler.call(event)
    else
      default_trap(event)
    end
  end

  # :nodoc:
  def self.peer_gone!(event : TrapEvent) : Nil
    @@peer_gone_handler.try &.call(event)
  end

  # :nodoc:
  # Log and `_exit(70)`. `_exit` rather than `exit`: after a trap the process
  # may be talking to a compromised peer; skip at_exit handlers and
  # finalizers and stop *now*. Process descriptors close with the process, so
  # `pdfork`'d children of this process are killed by the kernel.
  def self.default_trap(event : TrapEvent) : NoReturn
    STDERR.puts "privsep[#{event.process}]: trap (#{event.kind.to_s.downcase}) peer=#{event.peer}: #{event.reason}"
    STDERR.flush
    LibC._exit(70)
  end
end

module FreeBSD::Privsep
  # A copy of the descriptor *fd* (`dup(2)`, close-on-exec) that outlives the
  # handler call a received descriptor is closed after. The caller owns it.
  def self.keep_fd(fd : Int32) : Int32
    dup_fd(fd)
  end

  # Duplicate `fd` (close-on-exec). Used to hand the edge its own copy of a
  # descriptor so the caller's copy stays untouched by rights limiting and
  # closing.
  def self.dup_fd(fd : Int32) : Int32
    {% if flag?(:freebsd) || flag?(:dragonfly) %}
      copy = LibC.fcntl(fd, LibPrivsep::F_DUPFD_CLOEXEC, 0)
      raise IO::Error.from_errno("fcntl(F_DUPFD_CLOEXEC)") if copy < 0
      copy
    {% else %}
      raise ::FreeBSD::Capsicum::UnsupportedPlatformError.new
    {% end %}
  end
end

module FreeBSD::Privsep
  # Rights a descriptor needs to be usable as a Crystal `IO::FileDescriptor`:
  # `fcntl` (the constructor queries the blocking mode), `fstat`, and `event`
  # (kqueue registration for evented I/O). Unioned into every `rights:` list
  # of a privsep rpc unless `exact_rights: true`.
  FD_IO_RIGHTS = [:fcntl, :fstat, :event] of Symbol | ::FreeBSD::Capsicum::Capability::Right

  # Apply `rights` as the Capsicum hard limit on `fd` (see
  # `Capsicum::Capability::Rights#apply_to`). Elements may be `Symbol`s or
  # `Capsicum::Capability::Right`s. Unless `exact` is true, `FD_IO_RIGHTS`
  # are added so the receiver can wrap the descriptor in Crystal IO.
  def self.limit_fd(fd : Int32, rights : Enumerable(Symbol | ::FreeBSD::Capsicum::Capability::Right),
                    exact : Bool = false) : Nil
    set = ::FreeBSD::Capsicum::Capability::Rights.new
    FD_IO_RIGHTS.each { |right| set.set(::FreeBSD::Capsicum::Capability::Right.from(right)) } unless exact
    rights.each { |right| set.set(::FreeBSD::Capsicum::Capability::Right.from(right)) }
    set.apply_to(fd)
  end

  # 64-bit FNV-1a of an API signature; the `API_ID` exchanged in HELLO.
  def self.api_id(signature : String) : UInt64
    hash = 0xcbf29ce484222325_u64
    signature.each_byte do |byte|
      hash ^= byte
      hash = hash &* 0x100000001b3_u64
    end
    hash
  end
end
