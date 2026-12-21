require "../../privsep"

module FreeBSD::Services::Pkg
  # Joins package names into the wire format: one name per line (the nvlist
  # codec of `Privsep.service` has no array type; package names cannot
  # contain a newline).
  def self.pack(names : Enumerable(String)) : String
    String.build { |io| names.each { |name| io << name << '\n' } }
  end

  # Splits the wire format into names.
  def self.unpack(text : String) : Array(String)
    text.split('\n').reject(&.empty?)
  end
end

# The nvlist API of the package service (`FreeBSD::Services::Pkg::Api`; its
# generated `Client` is the typed client). Package name lists cross the wire
# as text, one name per line (`Pkg.pack` / `Pkg.unpack`).
FreeBSD::Privsep.service FreeBSD::Services::Pkg::Api do
  # Installs the missing packages of *names* (with their dependencies) and
  # returns the names that had to be installed, one per line.
  rpc ensure_installed(names : String), returns: String, timeout: 30.minutes
  # The subset of *names* that is installed, one per line.
  rpc installed(names : String), returns: String
  # Refreshes the catalogs of the enabled repositories (which must all be
  # allowed).
  rpc update_catalog, timeout: 10.minutes

  # Progress of a running `ensure_installed` or `update_catalog`. *kind* is the
  # libpkg event in snake case (`fetch_begin`, `install_begin`,
  # `install_finished`, `progress_tick`, ...); *package* the package name
  # (or the empty string); *current* and *total* the byte counts of a
  # `progress_tick`, or the counts of `update_add`/`update_remove` (0
  # otherwise). Free-text messages of libpkg are not forwarded.
  event progress(kind : String, package : String, current : Int64, total : Int64)

  # The operation is not enabled, a package name or a repository is not on
  # its allow-list, or the target is not set up. *reason* is one of
  # "unconfigured", "operation", "name", "repository", "target".
  error Denied, reason : String
  # A malformed request; *reason* is a fixed text, never the client's input.
  error Invalid, reason : String
  # "packages": more names than `max_packages` in one call.
  error LimitExceeded, limit : String
  # A libpkg failure; the details stay in the service's log.
  error Failed, operation : String
end
