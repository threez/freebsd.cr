# Entry point for `FreeBSD::Privsep` — OpenBSD-style privilege separation for
# Crystal programs on FreeBSD.
#
# Capsicum limits what a compromised process can *do*, but whatever it holds
# in memory (a KMS key, a database credential) can still be stolen. Privsep
# moves that state into its own sandboxed process and exposes only a narrow,
# typed protocol to the rest of the program — the role OpenBSD's `imsg`
# plays, built here on FreeBSD's `nvlist`.
#
# * `Privsep.service` declares an API (rpcs, events, errors) and generates a
#   typed client and an abstract handler for it.
# * `Privsep::Edge` is one guarded, multiplexed, fd-passing connection.
# * Inside `FreeBSD::Sandbox.define`, `process`/`serves`/`talks_to` declare
#   the process graph; each process gets its own sandbox directives.
#
# ```
# require "freebsd/sandbox"
# require "freebsd/privsep"
#
# FreeBSD::Privsep.service KMS do
#   rpc sign(key_id : String, data : Bytes) : Bytes
#   error KeyNotFound, key_id : String
# end
#
# class MyKMS < KMS::Handler
#   def sign(key_id : String, data : Bytes) : Bytes
#     raise KMS::KeyNotFound.new(key_id: key_id) unless key_id == "k1"
#     # ...
#   end
# end
#
# FreeBSD::Sandbox.define do
#   user "www"
#   talks_to :kms
#
#   process :kms do
#     serves KMS, with: MyKMS
#     user "_kms"
#   end
# end
#
# FreeBSD::Sandbox.kms.sign("k1", "payload".to_slice)
# ```
module FreeBSD::Privsep
  # True when running on a platform that supports privsep (FreeBSD or
  # DragonFlyBSD).
  SUPPORTED = {{ flag?(:freebsd) || flag?(:dragonfly) }}
end

require "./capsicum"
require "./nvlist"
require "./privsep/errors"
require "./privsep/lib_privsep"
require "./privsep/runtime"
require "./privsep/codec"
require "./privsep/wire"
require "./privsep/guard"
require "./privsep/edge"
require "./privsep/allow"
require "./privsep/daemon"
require "./privsep/harden"
require "./privsep/secret"
require "./privsep/service"
require "./privsep/supervisor"
