module FreeBSD
  module CloudInit
    # Base class for all cloud-init failures.
    class Error < Exception
    end

    # Invalid input (bad hostname, empty user name, ...).
    class ValidationError < Error
    end
  end

  module Crypt
    # crypt(3) failed (unsupported salt format, bad rounds, ...).
    class Error < Exception
    end
  end
end
