module FreeBSD::Unbound
  # Base class for all Unbound failures.
  class Error < Exception
  end

  # A name, address, record or option that cannot be rendered safely.
  class InvalidError < Error
  end

  # `Config#option` was given an option that loads files or code, changes
  # the process identity or weakens DNSSEC, without `unsafe: true`.
  class UnsafeOptionError < InvalidError
  end

  # The control socket could not be reached (not running, no permission,
  # wrong path, TLS failure).
  class ConnectionError < Error
    getter address : String

    def initialize(@address : String, message : String, cause : Exception? = nil)
      super(message, cause)
    end
  end

  # The server answered a command with `error ...`.
  class CommandError < Error
    getter command : String
    getter response : String

    def initialize(@command : String, @response : String)
      super("unbound: #{@command}: #{@response}")
    end
  end
end
