# The cloud-init service: build the NoCloud seed ISO and re-arm a cloned
# disk for another first boot, in a process that runs in Capsicum capability
# mode with no privileges. See `services/cloud_init/README.md`.
#
# ```
# require "freebsd/services/cloud_init"
#
# server = FreeBSD::Services::CloudInit::Server.new(allow_seed: true, allow_rearm: true)
# client = FreeBSD::Services::CloudInit::Api::Client.new(edge)
# seed = client.build_seed(meta, user_data, nil) # => IO::FileDescriptor, the ISO
# ```
module FreeBSD::Services::CloudInit
end

require "./cloud_init/api"
require "./cloud_init/iso"
require "./cloud_init/server"
