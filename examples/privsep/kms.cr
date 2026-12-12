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
#   head -c 32 /dev/random > /tmp/kms.key && chmod 600 /tmp/kms.key
#   sudo KMS_KEY=/tmp/kms.key /tmp/kms_example
#   curl 'http://127.0.0.1:8080/sign?key=k1&data=hello'
#   ps -o pid,user,command -ax | grep kms_example   # kms_example.frontend / .kms
require "http/server"
require "openssl/hmac"

require "../../src/freebsd/sandbox"

# ---- The API between frontend and kms ---------------------------------------

FreeBSD::Privsep.service KMS do
  rpc sign(key_id : String, data : Bytes), returns: Bytes, timeout: 2.seconds
  rpc public_info(key_id : String), returns: String
  error KeyNotFound, key_id : String
end

class KMSHandler < KMS::Handler
  KEY_ID = "k1"

  def initialize
    # The `open` directive in the kms process opened the key file as root,
    # before the privilege drop and cap_enter. Read it straight into secret
    # memory; the file handle itself was limited to read+fstat.
    @key = FreeBSD::Privsep::Secret.read(FreeBSD::Sandbox::Processes::Kms.keyfile, 32)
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
    serves KMS, with: KMSHandler
    user "_kms", chroot: "/var/empty"
    open("keyfile", File, rights: [:read, :fstat]) { File.open(ENV["KMS_KEY"]) }
    # `harden` (ptrace/core-dump off) is on by default in every child.
  end
end

# ---- main: everything below runs sandboxed in the supervisor ------------------

FreeBSD::Sandbox.frontend.serve
