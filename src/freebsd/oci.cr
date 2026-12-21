# Entry point for OCI runtime-spec support: run an OCI bundle
# (`config.json` plus a root filesystem) as a FreeBSD jail, the way
# sysutils/ocijail does for podman.
#
# Provides:
# - `FreeBSD::OCI::Config` — a typed `config.json` (ociVersion, process, root,
#   mounts, hostname, hooks, annotations, `linux.resources`, and the `freebsd`
#   section: jail parameters, devices, devfs rules, network)
# - `FreeBSD::OCI.convert` — pure conversion to a `Jail::Spec` (mounts,
#   devfs ruleset, rctl limits) plus the process to run, with typed
#   `Warning`s for everything that could not be applied
# - `FreeBSD::OCI::Runtime` — `create` / `start` / `kill` / `delete` / `state`
#   on top of `Jail::Handle`, state kept in a JSON file per container
#
# ```
# require "freebsd/oci"
#
# config = FreeBSD::OCI::Config.from_file("/bundles/web/config.json")
# conversion = FreeBSD::OCI.convert(config, "web", "/bundles/web")
# conversion.warnings.each { |warning| puts warning }
# conversion.spec.create # a jail; no process yet
#
# runtime = FreeBSD::OCI::Runtime.new
# runtime.create("web", "/bundles/web")
# runtime.start("web")
# runtime.kill("web", "TERM")
# runtime.delete("web")
# ```
#
# Parsing and conversion work for everyone (and on any platform); the
# lifecycle needs root on FreeBSD.
module FreeBSD::OCI
  # True when running on a platform with jails (FreeBSD).
  SUPPORTED = {{ flag?(:freebsd) }}
end

require "./jail/all"
require "./oci/errors"
require "./oci/warning"
require "./oci/config"
require "./oci/policy"
require "./oci/converter"
require "./oci/state"
require "./oci/runtime"
