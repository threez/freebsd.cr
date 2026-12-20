module FreeBSD::OCI
  # Base class for all OCI failures.
  class Error < Exception
  end

  # config.json is not valid JSON or has a field of the wrong type.
  class ParseError < Error
  end

  # `ociVersion` is not one this module understands (1.x).
  class UnsupportedVersionError < Error
    getter version : String

    def initialize(@version : String)
      super("unsupported OCI version #{@version.inspect} (only 1.x is supported)")
    end
  end

  # The config parses but cannot describe a jail (relative mount
  # destination, empty `process.args`, mount outside the root, ...).
  class InvalidConfigError < Error
  end

  # Base class for failures of the lifecycle (`Runtime`).
  class ContainerError < Error
    getter id : String

    def initialize(@id : String, message : String)
      super(message)
    end
  end

  # The container id is empty or has characters a jail name cannot hold.
  class InvalidIdError < ContainerError
  end

  # There is no container with that id.
  class NotFoundError < ContainerError
    def initialize(id : String)
      super(id, "no container #{id.inspect}")
    end
  end

  # A container with that id exists already.
  class AlreadyExistsError < ContainerError
    def initialize(id : String)
      super(id, "container #{id.inspect} already exists")
    end
  end

  # The operation does not apply in the container's current status
  # (`start` needs `created`, `delete` needs `created` or `stopped`, ...).
  class StatusError < ContainerError
    getter status : String

    def initialize(id : String, @status : String, wanted : String)
      super(id, "container #{id.inspect} is #{@status}, #{wanted} required")
    end
  end
end
