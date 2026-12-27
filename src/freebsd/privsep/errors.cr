module FreeBSD::Privsep
  # Base class for all `FreeBSD::Privsep` errors.
  class Error < Exception
  end

  # Raised internally by the wire/edge layer when the peer broke the protocol
  # (malformed frame, unknown op, unexpected fds, …). Never reaches user code
  # directly: the edge converts it into a trap (see `Privsep.trap!`).
  class ProtocolError < Error
  end

  # :nodoc:
  # A message larger than the sender's `Limits#max_frame`; nothing was sent.
  class FrameTooLargeError < Error
  end

  # Raised on the calling side when the remote handler raised.
  #
  # Errors declared in a service with `error Name, fields…` are re-raised as
  # their generated subclass (e.g. `KMS::KeyNotFound`). Any *undeclared*
  # exception crosses the wire only as a plain `RemoteError` with the message
  # `"internal error"` and the remote class name in `#remote_class`, so an
  # exception message can never leak a secret by accident. Opt into full
  # messages per service with `expose_errors true`.
  class RemoteError < Error
    getter remote_class : String

    def initialize(message : String? = nil, @remote_class : String = "")
      super(message)
    end
  end

  # Raised on the calling side when an rpc did not complete within its timeout.
  class TimeoutError < Error
  end

  # Raised on the calling side when the peer is gone (EOF, closed or trapped
  # edge). Pending calls are failed with this error.
  class PeerGoneError < Error
  end

  # Raised instead of `PeerGoneError` when the peer is a `restart:` process
  # that is down and will be started again: the call may be retried later.
  class PeerRestartingError < PeerGoneError
  end

  # Raised when a process asks for a peer client it has no `talks_to` edge to.
  class NoEdgeError < Error
  end

  # What a trap reports: which peer misbehaved and why.
  record TrapEvent, process : String, peer : String, reason : String, kind : TrapKind

  # Category of a `TrapEvent`.
  enum TrapKind
    # The peer broke the wire protocol (always an immediate trap).
    Violation
    # The peer exceeded a declared budget (rate limit, error budget, in-flight).
    Budget
    # The peer went away (EOF). Only fatal under a supervisor (fail fast).
    PeerGone
  end
end
