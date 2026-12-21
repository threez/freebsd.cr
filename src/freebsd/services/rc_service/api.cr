require "../../privsep"

module FreeBSD::Services::RcService
  # What an rc script did: its exit status (128 + signal when killed) and what
  # it printed (standard output, then standard error), cut at the service's
  # `max_output` per stream (`truncated`).
  record Outcome, exit_status : Int32, output : String, truncated : Bool do
    include ::FreeBSD::NVList::Serializable

    def success? : Bool
      exit_status == 0
    end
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
FreeBSD::Privsep.service FreeBSD::Services::RcService::Api do
  rpc status(name : String), returns: FreeBSD::Services::RcService::Outcome
  rpc start(name : String, force : Bool), returns: FreeBSD::Services::RcService::Outcome
  rpc stop(name : String, force : Bool), returns: FreeBSD::Services::RcService::Outcome
  rpc restart(name : String, force : Bool), returns: FreeBSD::Services::RcService::Outcome
  rpc reload(name : String, force : Bool), returns: FreeBSD::Services::RcService::Outcome
  # True when `onestatus` exits 0, false when it exits 1.
  rpc running(name : String), returns: Bool

  # The service name, the action or `force` is not allowed by the service's configuration.
  error Denied, what : String, name : String
  # The name is not a usable service name.
  error Invalid, reason : String
  # There is no rc script of that name.
  error NotFound, service : String
  # The status was neither 0 nor 1 (`running`), or the script could not be run.
  error Failed, reason : String
end
