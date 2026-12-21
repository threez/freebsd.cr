require "../../privsep"

module FreeBSD::Services::RcService
  # What an rc script did: its exit status (128 + signal when killed) and what
  # it printed (standard output, then standard error), cut at the service's
  # `max_output` per stream (`truncated`).
  record Outcome, exit_status : Int32, output : String, truncated : Bool do
    include ::FreeBSD::Privsep::Fields

    def success? : Bool
      exit_status == 0
    end
  end

  # The API of the rc service control service. A *name* is the name of an rc
  # script (`sshd`, `my-app`), never a path: the service looks the script up in
  # `/etc/rc.d` and the `local_startup` directories of its root itself.
  # `force` runs the `one<action>` form, which works when the service is not
  # enabled in rc.conf.
  #
  # A script that exits non-zero is an answer, not an error: see
  # `Outcome#exit_status`.
  FreeBSD::Privsep.service Api do
    rpc status(name : String), returns: Outcome
    rpc start(name : String, force : Bool), returns: Outcome
    rpc stop(name : String, force : Bool), returns: Outcome
    rpc restart(name : String, force : Bool), returns: Outcome
    rpc reload(name : String, force : Bool), returns: Outcome
    # True when `onestatus` exits 0, false when it exits 1.
    rpc running(name : String), returns: Bool
    # Narrows the services this handler may control to *services*, which
    # must be concrete names the configuration allows (never widens).
    rpc limit(services : FreeBSD::Privsep::NameList)

    # The service name, the action or `force` is not allowed by the service's configuration or limit.
    error Denied, what : String, name : String, benign: true
    # A `limit` that would allow more than the configuration or an earlier limit.
    error NotCapable, reason : String, benign: true
    # The name is not a usable service name.
    error Invalid, reason : String
    # There is no rc script of that name.
    error NotFound, service : String, benign: true
    # The status was neither 0 nor 1 (`running`), or the script could not be run.
    error Failed, reason : String
  end
end
