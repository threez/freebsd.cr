require "./launch_a_support"
require "../../src/freebsd/privsep"
require "../../src/freebsd/services/release"
require "http/server"
require "digest/sha256"

private alias LaunchSR = FreeBSD::Services::Release

private LAUNCH_REL_PAYLOAD = Bytes.new(200_000) { |i| ((i * 31) % 247).to_u8 }
private LAUNCH_REL_NAME    = "FreeBSD-15.2-RELEASE-amd64-ufs.raw.xz"
private LAUNCH_REL_DIR     = "/releases/VM-IMAGES/15.2-RELEASE/amd64/Latest"

# An https mirror on 127.0.0.1 with a throw-away certificate; yields its base
# URL and the certificate path (for SSL_CERT_FILE). Pending without openssl(1).
private def with_launch_mirror(& : String, String ->)
  dir = File.join(Dir.tempdir, "svc-launch-cert-#{Random::Secure.hex(6)}")
  Dir.mkdir_p(dir)
  cert = File.join(dir, "cert.pem")
  key = File.join(dir, "key.pem")
  made = Process.run("/usr/bin/openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key,
                                          "-out", cert, "-days", "2", "-subj", "/CN=127.0.0.1",
                                          "-addext", "subjectAltName=IP:127.0.0.1"],
    output: Process::Redirect::Close, error: Process::Redirect::Close)
  pending!("openssl cannot make a certificate") unless made.success?
  sha = Digest::SHA256.digest(LAUNCH_REL_PAYLOAD).hexstring
  context = OpenSSL::SSL::Context::Server.new
  context.certificate_chain = cert
  context.private_key = key
  server = HTTP::Server.new do |ctx|
    case ctx.request.path
    when "#{LAUNCH_REL_DIR}/CHECKSUM.SHA256"
      ctx.response.print("SHA256 (#{LAUNCH_REL_NAME}) = #{sha}\n")
    when "#{LAUNCH_REL_DIR}/#{LAUNCH_REL_NAME}"
      ctx.response.content_length = LAUNCH_REL_PAYLOAD.size
      ctx.response.write(LAUNCH_REL_PAYLOAD)
    else
      ctx.response.status_code = 404
    end
  end
  address = server.bind_tls("127.0.0.1", 0, context)
  spawn { server.listen }
  Fiber.yield
  begin
    yield "https://127.0.0.1:#{address.port}", cert
  ensure
    server.close
    FileUtils.rm_rf(dir)
  end
end

# Launches the release service for real: as an unprivileged `Sandbox.define`
# process without cap_enter (a built fixture, talking to a local https
# mirror) and through `Privsep::Daemon` on a Unix socket.
describe "FreeBSD::Services::Release launch" do
  it_on_capsicum "runs as an unprivileged `sandbox false` process of a graph" do
    with_launch_mirror do |base, cert|
      LaunchA.socket_dir do |dest|
        sha = Digest::SHA256.digest(LAUNCH_REL_PAYLOAD).hexstring
        result = LaunchA.fixture("release_launch.cr", {"MIRROR" => base, "DEST" => dest, "SSL_CERT_FILE" => cert})
        result.status.exit_code.should eq(0), "fixture failed: #{result.status.inspect}\n#{result.stderr}\n#{result.stdout}"
        out = result.stdout
        out.should contain("url: MIRROR#{LAUNCH_REL_DIR}/#{LAUNCH_REL_NAME}")
        out.should contain("fetched: #{LAUNCH_REL_NAME} #{LAUNCH_REL_PAYLOAD.size} #{sha}")
        out.should contain("verified: #{LAUNCH_REL_PAYLOAD.size}")
        out.should contain("progress: #{LAUNCH_REL_PAYLOAD.size}")
        out.should contain("denied: version")
        out.should contain("mismatch: #{LAUNCH_REL_NAME}")
        result.stderr.should contain("sandbox[release]: PRIVILEGED PROCESS")
        File.read(File.join(dest, LAUNCH_REL_NAME)).to_slice.should eq(LAUNCH_REL_PAYLOAD)
      end
    end
  end

  it_on_capsicum "serves clients of a Privsep::Daemon on a Unix socket" do
    with_launch_mirror do |base, cert|
      previous = ENV["SSL_CERT_FILE"]?
      ENV["SSL_CERT_FILE"] = cert
      LaunchA.socket_dir do |dir|
        path = File.join(dir, "release.sock")
        dest = File.join(dir, "images")
        Dir.mkdir(dest)
        factory = -> { LaunchSR::Server.new(mirrors: [base], versions: /15\.\d+/, branches: ["RELEASE"], max_bytes: 10_i64 << 20) }
        daemon = FreeBSD::Privsep::Daemon.new(LaunchSR::Api, factory, socket: path,
          allow_uids: [LibC.getuid.to_i], log: IO::Memory.new).start
        begin
          client = LaunchSR::Api::Client.connect(path, server_uid: LibC.getuid)
          directory = File.open(dest)
          result = client.fetch(LaunchSR::ImageSpec.release("15.2"), directory, true)
          result.file_name.should eq(LAUNCH_REL_NAME)
          result.size.should eq(LAUNCH_REL_PAYLOAD.size)
          client.verify(directory, LAUNCH_REL_NAME, result.sha256).size.should eq(LAUNCH_REL_PAYLOAD.size)
          # Denials are benign: they do not spend the error budget.
          200.times do
            expect_raises(LaunchSR::Api::Denied) { client.image_url(LaunchSR::ImageSpec.release("16.0")) }.what.should eq("version")
          end
          client.image_url(LaunchSR::ImageSpec.release("15.2")).should end_with(LAUNCH_REL_NAME)
          directory.close
          client.close
        ensure
          daemon.stop
        end
      end
    ensure
      previous ? (ENV["SSL_CERT_FILE"] = previous) : ENV.delete("SSL_CERT_FILE")
    end
  end
end
