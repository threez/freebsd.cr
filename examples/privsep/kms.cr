# Privilege separation for a key-holding service — the OpenBSD daemon
# pattern, declared in one place.
#
#   main ──talks_to──▶ frontend ──talks_to──▶ kms
#  (supervisor)       (HTTP, untrusted input)  (holds the key)
#
# * `kms` reads the signing key from disk *before* cap_enter (via an `open`
#   directive), keeps it in a `Privsep::Secret` (mlock'd, excluded from core
#   dumps, wiped on close), is hardened against ptrace, and exposes only
#   `sign` / `public_info` — never the key.
# * `frontend` parses untrusted HTTP. If it is compromised, the attacker can
#   ask kms to sign things (rate limited, audited) but cannot read the key:
#   it is not in frontend's address space, and frontend has no file access.
# * `main` stays minimal: it supervises, and kills the whole group if any
#   process traps (protocol violation, budget excess) or dies.
#
# Build and run (as root, so the processes can drop to their own users;
# create `_kms` with `pw useradd _kms -d /var/empty -s /usr/sbin/nologin`):
#
#   crystal build -D without_mt examples/privsep/kms.cr -o /tmp/kms_example
#   sudo sh -c 'umask 077; head -c 32 /dev/random > /var/run/kms.key'  # root's, 0600 from the first byte
#   sudo KMS_KEY=/var/run/kms.key /tmp/kms_example
#   curl 'http://127.0.0.1:8080/sign?key=k1&data=hello'
#
# The same `KMS` service can also run as a standalone daemon on a Unix socket
# (the wire format is plain libnv, so a C client can use it too):
#
#   FreeBSD::Privsep::Daemon.run(KMS, -> { KMSHandler.new(open_trusted_key(ENV["KMS_KEY"])) },
#     socket: "/var/run/kms/kms.sock", mode: 0o660, allow_uids: [0], allow_gids: [kms_gid])
#   client = KMS::Client.connect("/var/run/kms/kms.sock", server_uid: 0)
#   ps -o pid,user,command -ax | grep kms_example   # kms_example.frontend / .kms
require "http/server"
require "openssl/hmac"

require "../../src/freebsd/sandbox"

# Opened as root: refuse a key file somebody else could have swapped in (a
# symlink, a file of another user, a group/world readable key).
def open_trusted_key(path : String) : File
  info = File.info?(path, follow_symlinks: false)
  unless info && info.file? && info.owner_id == "0" && (info.permissions.value & 0o077) == 0
    abort "#{path} must be a regular file owned by root with mode 0600 (and not a symlink)"
  end
  File.open(path)
end

# ---- The API between frontend and kms ---------------------------------------

FreeBSD::Privsep.service KMS do
  rpc sign(key_id : String, data : Bytes), returns: Bytes, timeout: 2.seconds
  rpc public_info(key_id : String), returns: String
  # `benign`: asking for a key that does not exist is an expected refusal, it
  # does not spend the client's error budget (undeclared errors still do).
  error KeyNotFound, key_id : String, benign: true
end

class KMSHandler < KMS::Handler
  KEY_ID = "k1"

  # `keyfile` is the handle the `open` directive of the kms process opened
  # as root, before the privilege drop and cap_enter (limited to read+fstat).
  # Read it straight into secret memory.
  def initialize(keyfile : File)
    @key = FreeBSD::Privsep::Secret.read(keyfile, 32)
  end

  def sign(key_id : String, data : Bytes) : Bytes
    raise KMS::KeyNotFound.new(key_id: key_id) unless key_id == KEY_ID
    @key.use { |key| OpenSSL::HMAC.digest(:sha256, key, data) }
  end

  def public_info(key_id : String) : String
    raise KMS::KeyNotFound.new(key_id: key_id) unless key_id == KEY_ID
    "#{key_id}: HMAC-SHA256, #{@key.size} bytes, locked=#{@key.locked?}"
  end
end

# ---- The API between main and frontend ---------------------------------------

FreeBSD::Privsep.service Frontend do
  rpc serve
end

class FrontendHandler < Frontend::Handler
  def serve : Nil
    server = HTTP::Server.new do |ctx|
      params = ctx.request.query_params
      key = params["key"]? || "k1"
      begin
        mac = FreeBSD::Sandbox.kms.sign(key, (params["data"]? || "").to_slice)
        ctx.response.puts mac.hexstring
      rescue ex : KMS::KeyNotFound
        ctx.response.status = HTTP::Status::NOT_FOUND
        ctx.response.puts "unknown key #{ex.key_id}"
      end
    end
    server.bind(FreeBSD::Sandbox::Processes::Frontend.http)
    puts FreeBSD::Sandbox.kms.public_info("k1")
    puts "frontend listening on #{FreeBSD::Sandbox::Processes::Frontend.http.local_address}"
    server.listen
  end
end

# ---- The process graph ---------------------------------------------------------

FreeBSD::Sandbox.define do
  # main: no resources at all, it only supervises.
  talks_to :frontend, limits: {timeout: 365.days}

  process :frontend do
    serves Frontend, with: FrontendHandler
    user "nobody", chroot: "/var/empty"
    # Accepted connections inherit the listener's Capsicum rights, so the
    # listener needs read/write (and friends) for the HTTP server to serve.
    bind "http", "127.0.0.1", 8080,
      rights: [:accept, :listen, :getsockname, :getsockopt, :getpeername,
               :setsockopt, :event, :fcntl, :fstat, :read, :write, :shutdown]
    # At most 100 signatures/s and 16 concurrent ones; a compromised
    # frontend that exceeds this trips the kms guard and the group dies.
    talks_to :kms, limits: {rate: 100, max_in_flight: 16}
  end

  process :kms do
    # The factory runs after cap_enter, with the resources opened below.
    serves KMS, with: -> { KMSHandler.new(FreeBSD::Sandbox::Processes::Kms.keyfile) }
    user "_kms", chroot: "/var/empty"
    open("keyfile", File, rights: [:read, :fstat]) { open_trusted_key(ENV["KMS_KEY"]) }
    # `harden` (ptrace/core-dump off) is on by default in every child.
  end
end

# ---- main: everything below runs sandboxed in the supervisor ------------------

FreeBSD::Sandbox.frontend.serve
