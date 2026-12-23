require "../../privsep"
require "../../nvlist"

module FreeBSD::Services::Files
  # The API of the files service (`FreeBSD::Services::Files::Api`; its
  # generated `Client` is the typed client): installs bytes a less trusted
  # process rendered (nginx, pf, sshd, resolv.conf) at paths the policy
  # allows below a jail root. The client never names an absolute path: it
  # gives the jail's *root* directory (below a configured prefix) and a path
  # *inside* it. Nothing is executed and nothing is read from a template.
  FreeBSD::Privsep.service Api do
    # Writes *content* to *path* below *root* with *mode* and the owner *uid*
    # and *gid* (atomically: a temporary file, then a rename). True when the
    # file changed, false when it already had exactly this content, mode and
    # owner.
    rpc install(root : String, path : String, content : Bytes, mode : Int32, uid : Int32, gid : Int32), returns: Bool
    # Removes the regular file *path* below *root*; false when it is missing.
    # Directories and symlinks are never removed.
    rpc remove(root : String, path : String), returns: Bool
    # The SHA-256 of the regular file *path* below *root* as lower-case hex,
    # nil when it is missing.
    rpc digest(root : String, path : String), returns: String?

    # The service is not configured, or the root, path, mode or owner is not
    # one the policy allows. *reason* is a fixed text.
    error Denied, reason : String, benign: true
    # A malformed root or path. *reason* is a fixed text.
    error Invalid, reason : String, benign: true
    # The content is larger than the matching rule allows.
    error LimitExceeded, limit : String, benign: true
    # Any other failure; the details stay in the service's log.
    error Failed, operation : String, benign: true
  end
end
