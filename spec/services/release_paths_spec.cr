require "../spec_helper"
require "../../src/freebsd/privsep"
require "../../src/freebsd/services/release"
require "http/server"
require "file_utils"
require "digest/sha256"

private alias PR = FreeBSD::Services::Release

private PR_PAYLOAD = Bytes.new(120_000) { |i| ((i * 31) % 247).to_u8 }
private PR_NAME    = "FreeBSD-15.2-RELEASE-amd64-ufs.raw.xz"
private PR_DIR     = "/releases/VM-IMAGES/15.2-RELEASE/amd64/Latest"

private def pr_sha(bytes : Bytes) : String
  Digest::SHA256.digest(bytes).hexstring
end

private def pr_tmpdir(&)
  dir = File.join(Dir.tempdir, "svc-release-paths-#{Process.pid}-#{Random.rand(1_000_000)}")
  Dir.mkdir_p(dir)
  begin
    yield dir
  ensure
    FileUtils.rm_rf(dir)
  end
end

# A mirror whose answers the example chooses: with or without a length,
# with a CHECKSUM file that is empty or names another file.
private class PrMirror
  property? chunked = false
  property checksum_body : String = "SHA256 (#{PR_NAME}) = #{pr_sha(PR_PAYLOAD)}\n"
  property image_status = 200

  def handle(context : HTTP::Server::Context) : Nil
    response = context.response
    case context.request.path
    when "#{PR_DIR}/CHECKSUM.SHA256"
      response.print(@checksum_body)
    when "#{PR_DIR}/#{PR_NAME}"
      response.status_code = @image_status
      return unless @image_status == 200
      response.content_length = PR_PAYLOAD.size unless @chunked
      offset = 0
      while offset < PR_PAYLOAD.size
        count = Math.min(8192, PR_PAYLOAD.size - offset)
        response.write(PR_PAYLOAD[offset, count])
        response.flush
        offset += count
      end
    else
      response.status_code = 404
    end
  end
end

private def with_pr_mirror(& : PrMirror, String ->)
  dir = File.join(Dir.tempdir, "svc-release-paths-cert-#{Process.pid}-#{Random.rand(1_000_000)}")
  Dir.mkdir_p(dir)
  cert = File.join(dir, "cert.pem")
  key = File.join(dir, "key.pem")
  status = Process.run("/usr/bin/openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key,
                                            "-out", cert, "-days", "2", "-subj", "/CN=127.0.0.1",
                                            "-addext", "subjectAltName=IP:127.0.0.1"],
    output: Process::Redirect::Close, error: Process::Redirect::Close)
  pending!("openssl cannot make a certificate") unless status.success?
  previous = ENV["SSL_CERT_FILE"]?
  ENV["SSL_CERT_FILE"] = cert
  context = OpenSSL::SSL::Context::Server.new
  context.certificate_chain = cert
  context.private_key = key
  mirror = PrMirror.new
  server = HTTP::Server.new { |ctx| mirror.handle(ctx) }
  address = server.bind_tls("127.0.0.1", 0, context)
  spawn { server.listen }
  Fiber.yield
  begin
    yield mirror, "https://127.0.0.1:#{address.port}"
  ensure
    server.close
    previous ? (ENV["SSL_CERT_FILE"] = previous) : ENV.delete("SSL_CERT_FILE")
    FileUtils.rm_rf(dir)
  end
end

private def pr_client(server : PR::Server) : PR::Api::Client
  a, b = UNIXSocket.pair(Socket::Type::SEQPACKET)
  limits = FreeBSD::Privsep::Limits.new(error_rate: 10_000, error_budget: 100_000)
  FreeBSD::Privsep::Edge.new(b, peer: "main", local: "release", dispatcher: server, limits: limits).start
  PR::Api::Client.new(FreeBSD::Privsep::Edge.new(a, peer: "release", local: "main", limits: limits).start)
end

private def pr_server(base : String) : PR::Server
  PR::Server.new(mirrors: [base], versions: /15\.\d+/, branches: ["RELEASE"], max_bytes: 10_i64 << 20)
end

describe "FreeBSD::Services::Release paths" do
  {% if flag?(:freebsd) %}
    describe "what a client may name" do
      it "denies versions, branches and mirrors that only look like allowed ones" do
        client = pr_client(PR::Server.new(mirrors: ["https://download.freebsd.org"], versions: /.*/, branches: ["RELEASE", "BETA1"], max_bytes: 1_i64))
        hostile_versions = ["15.2/../../x", "15.2\n", "15.2 ", "", "15", "15.2.1", "-15.2", "15.2?x=1", "15.2#f", "%31%35.2", "１５.２", "x" * 5000, "1e1.2"]
        hostile_versions.each do |version|
          expect_raises(PR::Api::Denied) { client.image_url(PR::ImageSpec.release(version)) }.what.should eq("version")
        end
        ["release", "RELEASE\n", "RELEASE/..", "", "A-B", "BETA 1", "STABLE"].each do |branch|
          spec = PR::ImageSpec.new("15.2", branch, FreeBSD::Release::Arch::Amd64, FreeBSD::Release::Flavor::Plain,
            FreeBSD::Release::Fs::Ufs, FreeBSD::Release::DiskFormat::Raw, nil)
          expect_raises(PR::Api::Denied) { client.image_url(spec) }.what.should eq("branch")
        end
        # a branch that the list allows but the image name cannot hold
        odd = PR::Server.new(mirrors: ["https://download.freebsd.org"], versions: /.*/, branches: ["release", "A B"], max_bytes: 1_i64)
        oddc = pr_client(odd)
        ["release", "A B"].each do |branch|
          spec = PR::ImageSpec.new("15.2", branch, FreeBSD::Release::Arch::Amd64, FreeBSD::Release::Flavor::Plain,
            FreeBSD::Release::Fs::Ufs, FreeBSD::Release::DiskFormat::Raw, nil)
          expect_raises(PR::Api::Denied) { oddc.image_url(spec) }.what.should eq("version")
        end
        ["https://download.freebsd.org.evil.com", "https://download.freebsd.org@evil.com", "http://download.freebsd.org", "https://DOWNLOAD.freebsd.org:444",
         "", "https://download.freebsd.org/x", "https://download.freebsd.org\n"].each do |mirror|
          expect_raises(PR::Api::Denied) { client.image_url(PR::ImageSpec.release("15.2", mirror: mirror)) }.what.should eq("mirror")
        end
        client.image_url(PR::ImageSpec.release("15.2", mirror: "https://download.freebsd.org/")).should start_with("https://download.freebsd.org/")
      end

      it "denies a mirror when none is configured, though a version is allowed" do
        client = pr_client(PR::Server.new(versions: /15\.\d+/, branches: ["RELEASE"], max_bytes: 1_i64))
        expect_raises(PR::Api::Denied) { client.image_url(PR::ImageSpec.release("15.2")) }.what.should eq("mirror")
        expect_raises(PR::Api::Denied) { client.image_url(PR::ImageSpec.release("15.2", mirror: "https://download.freebsd.org")) }.what.should eq("mirror")
      end

      it "treats a file name and hash it is given as untrusted in verify" do
        pr_tmpdir do |dir|
          client = pr_client(PR::Server.new(mirrors: ["https://download.freebsd.org"], versions: /15\.\d+/, branches: ["RELEASE"], max_bytes: 1_i64))
          File.write(File.join(dir, PR_NAME), "content")
          directory = File.open(dir)
          ["../x", PR_NAME + "\n", " " + PR_NAME, PR_NAME.downcase, "FreeBSD-15.2-RELEASE-amd64-ufs.raw.xz/", "", "x" * 3000,
           "FreeBSD-15.2-RELEASE-amd64-ufs.raw.xz.part", "FreeBSD-16.0-RELEASE-amd64-ufs.raw.xz", "FreeBSD-15.2-CURRENT-amd64-ufs.raw.xz"].each do |name|
            expect_raises(PR::Api::Denied) { client.verify(directory, name, "0" * 64) }
          end
          ["", "0" * 63, "0" * 65, "g" * 64, "0" * 64 + "\n", " " + "0" * 63, "0" * 32].each do |hash|
            expect_raises(PR::Api::Denied) { client.verify(directory, PR_NAME, hash) }.what.should eq("sha256")
          end
          expect_raises(PR::Api::ChecksumMismatch) { client.verify(directory, PR_NAME, "0" * 64) }
          client.verify(directory, PR_NAME, Digest::SHA256.digest("content").hexstring.upcase).size.should eq(7)
          directory.close
        end
      end
    end

    describe "downloads that go wrong" do
      it "reports progress when the mirror sends no length" do
        with_pr_mirror do |mirror, base|
          mirror.chunked = true
          pr_tmpdir do |dir|
            client = pr_client(pr_server(base))
            events = Channel(UInt64).new(64)
            client.on_progress { |done, _total| events.send(done) rescue nil }
            directory = File.open(dir)
            result = client.fetch(PR::ImageSpec.release("15.2"), directory, true)
            result.size.should eq(PR_PAYLOAD.size)
            directory.close
            events.receive.should be > 0
          end
        end
      end

      it "answers DownloadFailed for a checksum list that is empty or lacks the image" do
        with_pr_mirror do |mirror, base|
          pr_tmpdir do |dir|
            client = pr_client(pr_server(base))
            directory = File.open(dir)
            ["", "garbage\n", "SHA256 (other.raw.xz) = #{"0" * 64}\n", "SHA256 (#{PR_NAME}) = nothex\n"].each do |body|
              mirror.checksum_body = body
              expect_raises(PR::Api::DownloadFailed) { client.fetch(PR::ImageSpec.release("15.2"), directory, true) }
            end
            Dir.children(dir).should be_empty
            directory.close
          end
        end
      end

      it "leaves nothing behind when the image is not there" do
        with_pr_mirror do |mirror, base|
          mirror.image_status = 404
          pr_tmpdir do |dir|
            client = pr_client(pr_server(base))
            directory = File.open(dir)
            expect_raises(PR::Api::DownloadFailed) { client.fetch(PR::ImageSpec.release("15.2"), directory, true) }.status.should eq(404)
            Dir.children(dir).should be_empty
            directory.close
          end
        end
      end
    end
  {% end %}
end
