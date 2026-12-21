require "../../privsep"

# The API of the rc.conf service. A `file` is an absolute path as the target
# sees it (`/etc/rc.conf`, `/etc/rc.conf.d/sshd`, `/usr/local/etc/rc.conf.d/x`);
# the service reaches it only through the directory descriptors of the
# target's `/etc` and `/usr/local/etc` it was given. `nil` means
# `/etc/rc.conf`. With `service`, the file is `/etc/rc.conf.d/<service>`.
module FreeBSD::Services::RcConf
  FreeBSD::Privsep.service Api do
    # The value of *name* in *file* alone (nil when unset or the file is missing).
    rpc get(name : String, file : String?), returns: String?
    # Sets `name="value"`; true when the file changed.
    rpc set(name : String, value : String, file : String?, service : String?), returns: Bool
    # Removes every assignment of *name*; true when something was removed.
    rpc delete(name : String, file : String?, service : String?), returns: Bool
    # Whether `<service>_enable` is YES in the rc.conf files and rc.conf.d.
    rpc enabled(service : String), returns: Bool
    # The variables rc.subr sees (defaults, rc.conf files, rc.conf.d of *service*), only the allowed names.
    rpc load(service : String?), returns: Hash(String, String)
    # Narrows the variable names this handler may use to *names*, which
    # must be concrete names the configuration allows (never widens).
    rpc limit_variables(names : FreeBSD::Privsep::NameList)
    # Narrows the files this handler may use to *files* (absolute paths the configuration allows).
    rpc limit_files(files : FreeBSD::Privsep::NameList)

    # The variable, file or the writing is not allowed by the service's configuration or limit.
    error Denied, what : String, name : String, benign: true
    # A `limit_*` that would allow more than the configuration or an earlier limit.
    error NotCapable, reason : String, benign: true
    # A name or path that cannot be used (a bad variable name, `..`, a NUL byte, a file outside the two directories).
    error Invalid, reason : String
    # The file system refused (a symlink in the way, a missing right, a file that is not regular, too large).
    error Failed, reason : String
  end
end
