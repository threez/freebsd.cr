require "../../privsep"
require "./records"

# The API of the cloud-init service. `Api::Client` is the typed client;
# `Server` (see `server.cr`) is the handler. Every value is an nvlist record
# or a descriptor: the service never opens a path chosen by the client.
#
# - `build_seed` answers with an anonymous in-memory file (`shm_open(SHM_ANON)`)
#   holding the ISO image, limited to read and seek.
# - `rearm` takes the directory descriptor of the mounted clone and works only
#   below it.
FreeBSD::Privsep.service FreeBSD::Services::CloudInit::Api do
  rpc build_seed(meta : FreeBSD::Services::CloudInit::Records::Meta,
    user_data : FreeBSD::Services::CloudInit::Records::UserData,
    network : FreeBSD::Services::CloudInit::Records::Network?),
    returns: IO::FileDescriptor, rights: [:read, :seek]
  rpc rearm(root : IO::FileDescriptor, host_keys : Bool, authorized_keys : Bool,
    clean_cache : Bool, hostid : Bool),
    returns: FreeBSD::Services::CloudInit::Records::Rearmed

  # The service was not configured to allow this command (or option).
  error Denied, what : String
  # The content is not valid (a bad value, an empty instance id, YAML that does not parse).
  error Invalid, reason : String
  # A clear-text password and the service does not allow them.
  error PlaintextPassword, reason : String
  # A private SSH host key and the service does not allow them.
  error PrivateKey, reason : String
  # The image would be larger than the service's limit.
  error TooLarge, limit : UInt64
  # The root descriptor could not be used (a symlink that does not stay inside, a missing right, a read-only file system).
  error Failed, reason : String
end
