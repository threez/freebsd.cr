require "../spec_helper"
require "../../src/freebsd/privsep"
require "../../src/freebsd/services/release"
require "http/server"
require "file_utils"
require "digest/sha256"

private alias SR = FreeBSD::Services::Release

private SVC_REL_PAYLOAD = Bytes.new(300_000) { |i| ((i * 17) % 249).to_u8 }
private SVC_REL_NAME    = "FreeBSD-15.2-RELEASE-amd64-ufs.raw.xz"
private SVC_REL_DIR     = "/releases/VM-IMAGES/15.2-RELEASE/amd64/Latest"

private def svc_rel_sha(bytes : Bytes) : String
  Digest::SHA256.digest(bytes).hexstring
end

# A scratch directory, removed after the block.
private def svc_rel_tmpdir(&)
  dir = File.join(Dir.tempdir, "svc-release-#{Process.pid}-#{Random.rand(1_000_000)}")
  Dir.mkdir_p(dir)
  begin
    yield dir
  ensure
    FileUtils.rm_rf(dir)
  end
end

# One throw-away self-signed certificate for 127.0.0.1 for all examples.
private class SvcRelCert
  @@paths : {String, String}?

  def self.paths : {String, String}?
    @@paths ||= begin
      dir = File.join(Dir.tempdir, "svc-release-cert-#{Process.pid}")
      Dir.mkdir_p(dir)
      cert = File.join(dir, "cert.pem")
      key = File.join(dir, "key.pem")
      status = Process.run("/usr/bin/openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key,
                                                "-out", cert, "-days", "2", "-subj", "/CN=127.0.0.1",
                                                "-addext", "subjectAltName=IP:127.0.0.1"],
        output: Process::Redirect::Close, error: Process::Redirect::Close)
      status.success? ? {cert, key} : nil
    end
  end
end

# What the mirror saw.
private class SvcRelMirror
  getter hits = [] of String
  property checksum : String = svc_rel_sha(SVC_REL_PAYLOAD)
  property redirect_image_to : String?
  property image_size : Int32 = SVC_REL_PAYLOAD.size

  def handle(context : HTTP::Server::Context) : Nil
    @hits << context.request.path
    response = context.response
    case context.request.path
    when "#{SVC_REL_DIR}/CHECKSUM.SHA256"
      response.print("SHA256 (#{SVC_REL_NAME}) = #{@checksum}\n")
    when "#{SVC_REL_DIR}/#{SVC_REL_NAME}"
      if target = @redirect_image_to
        response.redirect(target)
      else
        response.content_length = @image_size
        response.write(SVC_REL_PAYLOAD[0, @image_size])
      end
    else
      response.status_code = 404
    end
  end

  def image_hits : Int32
    @hits.count(&.ends_with?(SVC_REL_NAME))
  end
end

# An https mirror on 127.0.0.1 trusted through SSL_CERT_FILE; yields the
# mirror state and its base URL. Pending without a usable openssl(1).
private def with_svc_mirror(& : SvcRelMirror, String ->)
  cert, key = SvcRelCert.paths || pending!("openssl cannot make a certificate")
  previous = ENV["SSL_CERT_FILE"]?
  ENV["SSL_CERT_FILE"] = cert
  context = OpenSSL::SSL::Context::Server.new
  context.certificate_chain = cert
  context.private_key = key
  mirror = SvcRelMirror.new
  server = HTTP::Server.new { |ctx| mirror.handle(ctx) }
  address = server.bind_tls("127.0.0.1", 0, context)
  spawn { server.listen }
  Fiber.yield
  begin
    yield mirror, "https://127.0.0.1:#{address.port}"
  ensure
    server.close
    previous ? (ENV["SSL_CERT_FILE"] = previous) : ENV.delete("SSL_CERT_FILE")
  end
end

private def svc_rel_server(base : String) : SR::Server
  SR::Server.new(mirrors: [base], versions: /15\.\d+/, branches: ["RELEASE"], max_bytes: 10_i64 << 20)
end

private def svc_rel_client(server : SR::Server) : SR::Api::Client
  a, b = UNIXSocket.pair(Socket::Type::SEQPACKET)
  # Many denied requests in a row are the point of these examples: lift
  # the error-rate guard (which would trap the edge) for them.
  limits = FreeBSD::Privsep::Limits.new(error_rate: 1000, error_budget: 10_000)
  FreeBSD::Privsep::Edge.new(b, peer: "main", local: "release", dispatcher: server, limits: limits).start
  SR::Api::Client.new(FreeBSD::Privsep::Edge.new(a, peer: "release", local: "main", limits: limits).start)
end

private def svc_rel_spec(**options) : SR::ImageSpec
  SR::ImageSpec.release("15.2", **options)
end

describe "FreeBSD::Services::Release" do
  {% if flag?(:freebsd) %}
    describe "image_url" do
      it "names the URL on the configured mirror without fetching anything" do
        with_svc_mirror do |mirror, base|
          client = svc_rel_client(svc_rel_server(base))
          client.image_url(svc_rel_spec).should eq("#{base}#{SVC_REL_DIR}/#{SVC_REL_NAME}")
          client.image_url(svc_rel_spec(mirror: base + "/")).should eq("#{base}#{SVC_REL_DIR}/#{SVC_REL_NAME}")
          client.image_url(svc_rel_spec(flavor: FreeBSD::Release::Flavor::CloudInit, fs: FreeBSD::Release::Fs::Zfs, format: FreeBSD::Release::DiskFormat::Qcow2)).should end_with("FreeBSD-15.2-RELEASE-amd64-BASIC-CLOUDINIT-zfs.qcow2.xz")
          mirror.hits.should be_empty
        end
      end
    end

    describe "fetch" do
      it "downloads into the directory descriptor, verified, with progress events" do
        with_svc_mirror do |mirror, base|
          svc_rel_tmpdir do |dir|
            client = svc_rel_client(svc_rel_server(base))
            progress = [] of {UInt64, UInt64}
            client.on_progress { |done, total| progress << {done, total} }
            directory = File.open(dir)
            result = client.fetch(svc_rel_spec, directory, true)
            directory.close
            result.file_name.should eq(SVC_REL_NAME)
            result.size.should eq(SVC_REL_PAYLOAD.size)
            result.sha256.should eq(svc_rel_sha(SVC_REL_PAYLOAD))
            File.read(File.join(dir, SVC_REL_NAME)).to_slice.should eq(SVC_REL_PAYLOAD)
            Dir.children(dir).should eq([SVC_REL_NAME])
            Fiber.yield
            sleep 20.milliseconds
            progress.last?.should eq({SVC_REL_PAYLOAD.size.to_u64, SVC_REL_PAYLOAD.size.to_u64})
          end
        end
      end

      it "gives a finished image the configured file_mode (0600 by default)" do
        with_svc_mirror do |mirror, base|
          [{nil, 0o600}, {0o640, 0o640}].each do |(mode, expected)|
            svc_rel_tmpdir do |dir|
              server = mode ? SR::Server.new(mirrors: [base], versions: /15\.\d+/, branches: ["RELEASE"], max_bytes: 10_i64 << 20, file_mode: mode) : svc_rel_server(base)
              directory = File.open(dir)
              svc_rel_client(server).fetch(svc_rel_spec, directory, true)
              directory.close
              (File.info(File.join(dir, SVC_REL_NAME)).permissions.value & 0o777).should eq(expected)
            end
          end
        end
      end

      it "refuses a file_mode other than 0600 and 0640" do
        expect_raises(ArgumentError) { SR::Server.new(file_mode: 0o644) }
        expect_raises(ArgumentError) { SR::Server.new(file_mode: 0o666) }
      end

      it "reuses a verified file that is already there" do
        with_svc_mirror do |mirror, base|
          svc_rel_tmpdir do |dir|
            client = svc_rel_client(svc_rel_server(base))
            2.times do
              directory = File.open(dir)
              client.fetch(svc_rel_spec, directory, true).sha256.should eq(svc_rel_sha(SVC_REL_PAYLOAD))
              directory.close
            end
            mirror.image_hits.should eq(1)
          end
        end
      end

      it "skips the CHECKSUM request when asked not to verify and reports the hash it computed" do
        with_svc_mirror do |mirror, base|
          svc_rel_tmpdir do |dir|
            client = svc_rel_client(svc_rel_server(base))
            directory = File.open(dir)
            result = client.fetch(svc_rel_spec, directory, false)
            directory.close
            result.sha256.should eq(svc_rel_sha(SVC_REL_PAYLOAD))
            mirror.hits.any?(&.ends_with?("CHECKSUM.SHA256")).should be_false
          end
        end
      end

      it "raises ChecksumMismatch and leaves nothing in the directory" do
        with_svc_mirror do |mirror, base|
          svc_rel_tmpdir do |dir|
            mirror.checksum = "0" * 64
            client = svc_rel_client(svc_rel_server(base))
            directory = File.open(dir)
            expect_raises(SR::Api::ChecksumMismatch) { client.fetch(svc_rel_spec, directory, true) }.file_name.should eq(SVC_REL_NAME)
            directory.close
            Dir.children(dir).should be_empty
          end
        end
      end

      it "stops at max_bytes with DownloadFailed and leaves nothing behind" do
        with_svc_mirror do |mirror, base|
          svc_rel_tmpdir do |dir|
            client = svc_rel_client(SR::Server.new(mirrors: [base], versions: /15\.\d+/, branches: ["RELEASE"], max_bytes: 1000_i64))
            directory = File.open(dir)
            expect_raises(SR::Api::DownloadFailed) { client.fetch(svc_rel_spec, directory, true) }.status.should eq(0)
            directory.close
            Dir.children(dir).should be_empty
          end
        end
      end

      it "reports the HTTP status of a failure" do
        with_svc_mirror do |mirror, base|
          svc_rel_tmpdir do |dir|
            client = svc_rel_client(svc_rel_server(base))
            directory = File.open(dir)
            expect_raises(SR::Api::DownloadFailed) { client.fetch(svc_rel_spec(arch: FreeBSD::Release::Arch::Riscv64), directory, true) }.status.should eq(404)
            directory.close
          end
        end
      end

      it "writes through the descriptor only: a symlink with the image's name is replaced, not followed" do
        with_svc_mirror do |mirror, base|
          svc_rel_tmpdir do |dir|
            outside = File.join(dir, "outside")
            inside = File.join(dir, "inside")
            Dir.mkdir_p(inside)
            File.write(outside, "do not touch")
            File.symlink(outside, File.join(inside, SVC_REL_NAME))
            File.symlink(outside, File.join(inside, SVC_REL_NAME + ".part"))
            client = svc_rel_client(svc_rel_server(base))
            directory = File.open(inside)
            client.fetch(svc_rel_spec, directory, true)
            directory.close
            File.read(outside).should eq("do not touch")
            File.symlink?(File.join(inside, SVC_REL_NAME)).should be_false
            File.read(File.join(inside, SVC_REL_NAME)).to_slice.should eq(SVC_REL_PAYLOAD)
          end
        end
      end

      it "refuses a destination that is not a directory" do
        with_svc_mirror do |mirror, base|
          svc_rel_tmpdir do |dir|
            client = svc_rel_client(svc_rel_server(base))
            File.write(File.join(dir, "file"), "x")
            file = File.open(File.join(dir, "file"))
            expect_raises(SR::Api::BadDestination) { client.fetch(svc_rel_spec, file, true) }
            file.close
            mirror.hits.should be_empty
          end
        end
      end

      it "refuses a redirect to a host that is not a mirror, before connecting to it" do
        with_svc_mirror do |mirror, base|
          svc_rel_tmpdir do |dir|
            port = base.split(':').last
            mirror.redirect_image_to = "https://localhost:#{port}/elsewhere/#{SVC_REL_NAME}"
            client = svc_rel_client(svc_rel_server(base))
            directory = File.open(dir)
            expect_raises(SR::Api::Denied) { client.fetch(svc_rel_spec, directory, false) }.what.should eq("host")
            directory.close
            mirror.hits.none?(&.includes?("elsewhere")).should be_true
            Dir.children(dir).should be_empty
          end
        end
      end

      it "refuses a redirect from the mirror to plain http" do
        with_svc_mirror do |mirror, base|
          svc_rel_tmpdir do |dir|
            mirror.redirect_image_to = "http://127.0.0.1:#{base.split(':').last}/x"
            client = svc_rel_client(svc_rel_server(base))
            directory = File.open(dir)
            # The library's own https-to-http refusal answers first.
            expect_raises(SR::Api::DownloadFailed) { client.fetch(svc_rel_spec, directory, false) }.status.should eq(0)
            directory.close
            Dir.children(dir).should be_empty
          end
        end
      end
    end

    describe "allow-lists" do
      it "denies what is not configured, and sends no request" do
        with_svc_mirror do |mirror, base|
          svc_rel_tmpdir do |dir|
            client = svc_rel_client(svc_rel_server(base))
            directory = File.open(dir)
            denied = ->(what : String, spec : SR::ImageSpec) do
              expect_raises(SR::Api::Denied) { client.fetch(spec, directory, true) }.what.should eq(what)
              expect_raises(SR::Api::Denied) { client.image_url(spec) }.what.should eq(what)
            end
            denied.call("mirror", svc_rel_spec(mirror: "https://example.org"))
            denied.call("mirror", svc_rel_spec(mirror: base + "/x"))
            denied.call("version", SR::ImageSpec.release("16.0"))
            denied.call("version", SR::ImageSpec.release("15.2.1"))
            denied.call("version", SR::ImageSpec.release("115.20"))
            denied.call("branch", SR::ImageSpec.new("15.2", "CURRENT", FreeBSD::Release::Arch::Amd64, FreeBSD::Release::Flavor::Plain, FreeBSD::Release::Fs::Ufs, FreeBSD::Release::DiskFormat::Raw, nil))
            directory.close
            mirror.hits.should be_empty
            Dir.children(dir).should be_empty
          end
        end
      end

      it "allows nothing with the default configuration" do
        svc_rel_tmpdir do |dir|
          client = svc_rel_client(SR::Server.new)
          directory = File.open(dir)
          expect_raises(SR::Api::Denied) { client.fetch(svc_rel_spec, directory, true) }.what.should eq("version")
          expect_raises(SR::Api::Denied) { client.image_url(svc_rel_spec) }
          expect_raises(SR::Api::Denied) { client.verify(directory, SVC_REL_NAME, "0" * 64) }.what.should eq("version")
          directory.close
        end
      end

      it "needs a size limit to download" do
        with_svc_mirror do |mirror, base|
          svc_rel_tmpdir do |dir|
            client = svc_rel_client(SR::Server.new(mirrors: [base], versions: /15\.\d+/, branches: ["RELEASE"]))
            directory = File.open(dir)
            expect_raises(SR::Api::Denied) { client.fetch(svc_rel_spec, directory, true) }.what.should eq("max_bytes")
            directory.close
            mirror.hits.should be_empty
          end
        end
      end

      it "accepts https mirrors only, without credentials, query or fragment" do
        ["http://download.freebsd.org", "ftp://x", "download.freebsd.org", "https://user:pw@x.org", "https://x.org?a=1",
         "https://x.org#f", "https://"].each do |mirror|
          expect_raises(ArgumentError) { SR::Server.new(mirrors: [mirror]) }
        end
        SR::Server.new(mirrors: ["https://download.freebsd.org/"]).mirrors.should eq(["https://download.freebsd.org"])
      end
    end

    describe "verify" do
      it "checks a file of the directory against a SHA-256" do
        svc_rel_tmpdir do |dir|
          File.write(File.join(dir, SVC_REL_NAME), SVC_REL_PAYLOAD)
          client = svc_rel_client(svc_rel_server("https://127.0.0.1:1"))
          directory = File.open(dir)
          result = client.verify(directory, SVC_REL_NAME, svc_rel_sha(SVC_REL_PAYLOAD).upcase)
          result.size.should eq(SVC_REL_PAYLOAD.size)
          result.sha256.should eq(svc_rel_sha(SVC_REL_PAYLOAD))
          expect_raises(SR::Api::ChecksumMismatch) { client.verify(directory, SVC_REL_NAME, "0" * 64) }.file_name.should eq(SVC_REL_NAME)
          directory.close
        end
      end

      it "refuses odd names and hashes, a missing file and a symlink" do
        svc_rel_tmpdir do |dir|
          File.write(File.join(dir, "outside"), SVC_REL_PAYLOAD)
          File.symlink(File.join(dir, "outside"), File.join(dir, SVC_REL_NAME))
          client = svc_rel_client(svc_rel_server("https://127.0.0.1:1"))
          directory = File.open(dir)
          good = svc_rel_sha(SVC_REL_PAYLOAD)
          expect_raises(SR::Api::NotFound) { client.verify(directory, SVC_REL_NAME, good) }.file_name.should eq(SVC_REL_NAME)
          expect_raises(SR::Api::NotFound) { client.verify(directory, "FreeBSD-15.2-RELEASE-arm64-aarch64-ufs.raw.xz", good) }
          ["outside", "../x", "/etc/passwd", "", SVC_REL_NAME + "/"].each do |name|
            expect_raises(SR::Api::Denied) { client.verify(directory, name, good) }.what.should eq("file_name")
          end
          expect_raises(SR::Api::Denied) { client.verify(directory, "FreeBSD-16.0-RELEASE-amd64-ufs.raw.xz", good) }.what.should eq("version")
          expect_raises(SR::Api::Denied) { client.verify(directory, SVC_REL_NAME, "xyz") }.what.should eq("sha256")
          directory.close
        end
      end
    end

    describe "capability mode" do
      it_on_capsicum "cannot work in Capsicum: it needs the network, so the process is not sandboxed" do
        with_svc_mirror do |mirror, base|
          svc_rel_tmpdir do |dir|
            in_sandbox_child do
              client = svc_rel_client(svc_rel_server(base))
              directory = File.open(dir)
              FreeBSD::Capsicum.sandbox!
              # A new connection is not permitted in capability mode: the
              # service reports a failed download (no status), not a crash.
              expect_raises(SR::Api::DownloadFailed) { client.fetch(svc_rel_spec, directory, false) }.status.should eq(0)
            end
          end
        end
      end
    end
  {% else %}
    pending "requires FreeBSD"
  {% end %}
end
