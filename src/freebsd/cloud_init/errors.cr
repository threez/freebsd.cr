module FreeBSD
  module CloudInit
    # Base class for all cloud-init failures.
    class Error < Exception
    end

    # Invalid input (bad hostname, empty user name, ...).
    class ValidationError < Error
    end

    # A clear-text password (`plain_text_passwd`, a `chpasswd` password of
    # type `text`, a `passwd:` that is not a crypt hash) was given without
    # `UserData#allow_plaintext_passwords`.
    class PlaintextPasswordError < ValidationError
    end

    # A private SSH host key (`ssh_keys["..._private"]`) was given without
    # `UserData#allow_private_keys`.
    class PrivateKeyError < ValidationError
    end
  end

  module Crypt
    # crypt(3) failed (unsupported salt format, bad rounds, ...).
    class Error < Exception
    end
  end
end
