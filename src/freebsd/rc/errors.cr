module FreeBSD::RC
  # Base class for all rc failures.
  class Error < Exception
  end

  # A variable, service or action name that could not be used safely
  # (empty, a path, shell syntax).
  class InvalidNameError < Error
  end

  # An rc script of a non-host `root:` would run on the host (chroot is not a
  # confinement). Pass `trusted_root: true` for a tree you control, or run it
  # through `jail:`.
  class UntrustedRootError < Error
    getter service : String
    getter root : String

    def initialize(@service : String, @root : String)
      super("refusing to run rc script #{@service} of #{@root} under chroot: the root is not trusted " \
            "(pass trusted_root: true, or use jail:)")
    end
  end

  # The rc script does not exist in any of the rc directories.
  class NotFoundError < Error
    getter service : String

    def initialize(@service : String, message : String? = nil)
      super(message || "rc script not found: #{@service}")
    end
  end

  # The rc script ran and exited with a non-zero status (or was killed).
  # Carries the action, the exit status and what the script printed.
  class CommandError < Error
    getter service : String
    getter action : String
    # Exit status; 128 + signal number when the script was killed.
    getter exit_status : Int32
    # Standard output followed by standard error.
    getter output : String

    def initialize(@service : String, @action : String, @exit_status : Int32, @output : String)
      detail = @output.strip
      detail = ": #{detail}" unless detail.empty?
      super("service #{@service} #{@action} exited with status #{@exit_status}#{detail}")
    end
  end
end
