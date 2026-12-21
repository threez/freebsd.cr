# Entry point for building cloud-init input for FreeBSD's nuageinit(8):
# the NoCloud seed (an ISO 9660 image labelled `cidata` holding
# `meta-data`, `user-data` and `network-config`), typed user-data,
# meta-data and network configuration, SHA-512 password hashes, and
# re-arming a cloned disk for another first boot.
#
# Provides:
# - `FreeBSD::CloudInit::Seed` — the seed ISO, built in memory over `freebsd/archive`
# - `FreeBSD::CloudInit::UserData` / `MetaData` / `NetworkConfig` — typed, serialised with YAML
# - `FreeBSD::Crypt.sha512` — crypt(3) `$6$` hashes for `passwd:` and `chpasswd`
# - `FreeBSD::CloudInit.rearm` — `touch /firstboot`, new host keys, no old authorized_keys
#
# ```
# require "freebsd/cloud_init"
#
# user_data = FreeBSD::CloudInit::UserData.new
# user_data.hostname = "vm0"
# user = FreeBSD::CloudInit::User.new("admin", sudo: "ALL=(ALL) NOPASSWD:ALL")
# user.ssh_authorized_keys << File.read("id_ed25519.pub").strip
# user_data.users << user
#
# seed = FreeBSD::CloudInit::Seed.new(
#   FreeBSD::CloudInit::MetaData.new("iid-vm0", local_hostname: "vm0"), user_data)
# File.open("seed.iso", "w") { |file| seed.write(file) }
# ```
#
# The keys come from /usr/libexec/nuageinit (FreeBSD 15.2); keys it does
# not handle are reported in `#warnings` and logged under
# `freebsd.cloud_init`.
module FreeBSD::CloudInit
  # True when the ISO writer and crypt(3) are available (FreeBSD).
  SUPPORTED = {{ flag?(:freebsd) }}

  Log = ::Log.for("freebsd.cloud_init")
end

require "yaml"
require "log"
require "../freebsd/archive"
require "./safe_fs"
require "./atomic_file"
require "./cloud_init/errors"
require "./cloud_init/lib_crypt"
require "./cloud_init/crypt"
require "./cloud_init/yaml_support"
require "./cloud_init/network_config"
require "./cloud_init/user_data"
require "./cloud_init/meta_data"
require "./cloud_init/seed"
require "./cloud_init/rearm"
