require "../../privsep"
require "../cloud_wire"

module FreeBSD::Services::RcConf
  # The variables `load` returns: name to value.
  record Variables, values : Hash(String, String) do
    include ::FreeBSD::NVList::Serializable

    @[::FreeBSD::NVList::Field(converter: ::FreeBSD::Services::CloudWire::StringMap)]
    @values : Hash(String, String)
  end
end

# The API of the rc.conf service. A `file` is an absolute path as the target
# sees it (`/etc/rc.conf`, `/etc/rc.conf.d/sshd`, `/usr/local/etc/rc.conf.d/x`);
# the service reaches it only through the directory descriptors of the
# target's `/etc` and `/usr/local/etc` it was given. `nil` means
# `/etc/rc.conf`. With `service`, the file is `/etc/rc.conf.d/<service>`.
FreeBSD::Privsep.service FreeBSD::Services::RcConf::Api do
  # The value of *name* in *file* alone (nil when unset or the file is missing).
  rpc get(name : String, file : String?), returns: String?
  # Sets `name="value"`; true when the file changed.
  rpc set(name : String, value : String, file : String?, service : String?), returns: Bool
  # Removes every assignment of *name*; true when something was removed.
  rpc delete(name : String, file : String?, service : String?), returns: Bool
  # Whether `<service>_enable` is YES in the rc.conf files and rc.conf.d.
  rpc enabled(service : String), returns: Bool
  # The variables rc.subr sees (defaults, rc.conf files, rc.conf.d of *service*), only the allowed names.
  rpc load(service : String?), returns: FreeBSD::Services::RcConf::Variables

  # The variable, file or the writing is not allowed by the service's configuration.
  error Denied, what : String, name : String
  # A name or path that cannot be used (a bad variable name, `..`, a NUL byte, a file outside the two directories).
  error Invalid, reason : String
  # The file system refused (a symlink in the way, a missing right, a file that is not regular, too large).
  error Failed, reason : String
end
