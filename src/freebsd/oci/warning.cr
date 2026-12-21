module FreeBSD::OCI
  # Something in the config that the conversion could not honour as written.
  # Conversion never fails for these: the container is created without the
  # feature (`Kind::Unsupported`, `Kind::Ignored`) or with the nearest thing
  # FreeBSD has (`Kind::Approximated`), and the caller decides whether that
  # is acceptable.
  struct Warning
    enum Kind
      # FreeBSD has no equivalent: the field is not applied.
      Unsupported
      # Accepted and harmless to drop (Linux-only mount options, ...).
      Ignored
      # Applied, but differently from what the field means on Linux.
      Approximated
    end

    getter kind : Kind
    # The config field, JSON-path style (`"mounts[2].type"`).
    getter field : String
    getter message : String

    def initialize(@kind : Kind, @field : String, @message : String)
    end

    def to_s(io : IO) : Nil
      io << @kind.to_s.downcase << ": " << @field << ": " << @message
    end
  end
end
