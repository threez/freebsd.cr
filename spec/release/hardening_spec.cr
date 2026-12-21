require "./spec_helper"

private alias R = FreeBSD::Release

private HARDEN_PAYLOAD = Bytes.new(300_000) { |i| ((i * 17) % 249).to_u8 }

private def hardening_handler : Proc(HTTP::Server::Context, Nil)
  ->(context : HTTP::Server::Context) do
    request = context.request
    response = context.response
    case request.path
    when "/file"
      response.content_length = HARDEN_PAYLOAD.size
      response.write(HARDEN_PAYLOAD)
    when "/file-or-lie"
      # Answers every Range request with a 206 that starts at 0, as a
      # broken or hostile server would.
      if request.headers["Range"]?
        response.status_code = 206
        response.headers["Content-Range"] = "bytes 0-#{HARDEN_PAYLOAD.size - 1}/#{HARDEN_PAYLOAD.size}"
        response.content_length = HARDEN_PAYLOAD.size
        response.write(HARDEN_PAYLOAD)
      else
        response.content_length = HARDEN_PAYLOAD.size
        response.write(HARDEN_PAYLOAD)
      end
    when "/chunked"
      # No Content-Length: 100 chunks of 10 KiB.
      100.times { response.write(Bytes.new(10_240, 65_u8)) }
    when "/trickle"
      40.times do
        response.write(Bytes.new(1, 65_u8))
        response.flush
        sleep 100.milliseconds
      end
    else
      response.status_code = 404
    end
  end
end

# An https server with a throw-away self-signed certificate for 127.0.0.1;
# the client trusts it through SSL_CERT_FILE. Pending when openssl(1) is
# not usable.
private def with_https_server(handler, & : String ->)
  with_tmpdir do |dir|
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
    server = HTTP::Server.new(handler)
    address = server.bind_tls("127.0.0.1", 0, context)
    spawn { server.listen }
    Fiber.yield
    begin
      yield "https://127.0.0.1:#{address.port}"
    ensure
      server.close
      previous ? (ENV["SSL_CERT_FILE"] = previous) : ENV.delete("SSL_CERT_FILE")
    end
  end
end

describe "FreeBSD::Release hardening" do
  it "refuses a redirect from https to http" do
    with_http_server(hardening_handler) do |plain|
      redirector = ->(context : HTTP::Server::Context) do
        context.response.redirect("#{plain}/file")
      end
      with_https_server(redirector) do |secure|
        error = expect_raises(R::DownloadError, /https to http/) { R::Http.get_string("#{secure}/x") }
        error.url.should start_with(plain)
        with_tmpdir do |dir|
          expect_raises(R::DownloadError, /https to http/) { R::Http.download("#{secure}/x", File.join(dir, "out")) }
          Dir.children(dir).should be_empty
        end
      end
    end
  end

  it "still follows http to http redirects" do
    handler = ->(context : HTTP::Server::Context) do
      context.request.path == "/hop" ? context.response.redirect("/file") : hardening_handler.call(context)
    end
    with_http_server(handler) do |base|
      R::Http.get_string("#{base}/hop", max_bytes: 1_000_000).bytesize.should eq(HARDEN_PAYLOAD.size)
    end
  end

  it "caps get_string by Content-Length and by what actually arrives" do
    with_http_server(hardening_handler) do |base|
      expect_raises(R::DownloadError, /limit/) { R::Http.get_string("#{base}/file", max_bytes: 1000) }
      expect_raises(R::DownloadError, /limit/) { R::Http.get_string("#{base}/chunked", max_bytes: 50_000) }
      R::Http.get_string("#{base}/chunked").bytesize.should eq(100 * 10_240)
    end
  end

  it "caps a download and leaves nothing behind" do
    with_http_server(hardening_handler) do |base|
      with_tmpdir do |dir|
        path = File.join(dir, "out")
        expect_raises(R::DownloadError, /limit/) { R::Http.download("#{base}/file", path, max_bytes: 1000) }
        expect_raises(R::DownloadError, /limit/) { R::Http.download("#{base}/chunked", path, max_bytes: 50_000) }
        Dir.children(dir).should be_empty
      end
    end
  end

  it "stops a download that trickles past the deadline" do
    with_http_server(hardening_handler) do |base|
      with_tmpdir do |dir|
        expect_raises(R::DownloadError, /timeout/) do
          R::Http.download("#{base}/trickle", File.join(dir, "out"), deadline: 500.milliseconds)
        end
        File.exists?(File.join(dir, "out")).should be_false
      end
    end
  end

  it "does not write through a symlinked .part" do
    with_http_server(hardening_handler) do |base|
      with_tmpdir do |dir|
        victim = File.join(dir, "victim")
        File.write(victim, "PRECIOUS")
        path = File.join(dir, "out")
        File.symlink(victim, path + ".part")
        R::Http.download("#{base}/file", path)
        File.read(victim).should eq("PRECIOUS")
        File.read(path).to_slice.should eq(HARDEN_PAYLOAD)
        File.symlink?(path + ".part").should be_false
      end
    end
  end

  it "does not resume a .part that is not ours alone" do
    with_http_server(hardening_handler) do |base|
      with_tmpdir do |dir|
        path = File.join(dir, "out")
        File.write(path + ".part", "evil-prefix", perm: File::Permissions.new(0o666))
        File.chmod(path + ".part", 0o666)
        R::Http.download("#{base}/file-or-lie", path)
        # A resumed part would have started with the planted prefix.
        File.read(path).to_slice.should eq(HARDEN_PAYLOAD)
      end
    end
  end

  it "creates the part with mode 0600" do
    with_tmpdir do |dir|
      mode = nil
      handler = ->(context : HTTP::Server::Context) do
        # While the body is served the part exists; look at it.
        part = Dir.children(dir).find(&.ends_with?(".part"))
        mode = File.info(File.join(dir, part)).permissions.value if part
        context.response.content_length = 1
        context.response.print("x")
      end
      with_http_server(handler) do |base|
        R::Http.download("#{base}/", File.join(dir, "out"))
      end
      mode.should eq(0o600)
    end
  end

  it "rejects a 206 whose Content-Range does not start at the offset" do
    with_http_server(hardening_handler) do |base|
      with_tmpdir do |dir|
        path = File.join(dir, "out")
        File.write(path + ".part", HARDEN_PAYLOAD[0, 1000])
        File.chmod(path + ".part", 0o600)
        expect_raises(R::DownloadError, /Content-Range/) { R::Http.download("#{base}/file-or-lie", path) }
        File.exists?(path).should be_false
        File.exists?(path + ".part").should be_false
      end
    end
  end

  it "verifies before renaming into place" do
    with_http_server(hardening_handler) do |base|
      with_tmpdir do |dir|
        path = File.join(dir, "out")
        wrong = R::Checksum.new(R::Algorithm::Sha256, "0" * 64)
        expect_raises(R::ChecksumMismatchError) { R::Http.download("#{base}/file", path, checksum: wrong) }
        Dir.children(dir).should be_empty
        right = R::Checksum.of(IO::Memory.new(HARDEN_PAYLOAD))
        R::Http.download("#{base}/file", path, checksum: right).should eq(path)
        File.read(path).to_slice.should eq(HARDEN_PAYLOAD)
      end
    end
  end

  it "hands out the verified descriptor, not the name" do
    with_http_server(hardening_handler) do |base|
      with_tmpdir do |dir|
        path = File.join(dir, "out")
        right = R::Checksum.of(IO::Memory.new(HARDEN_PAYLOAD))
        file = R::Http.download_file("#{base}/file", path, checksum: right)
        begin
          # Another user replaces the name after verification.
          File.delete(path)
          File.write(path, "swapped")
          io = IO::Memory.new
          IO.copy(file, io)
          io.to_slice.should eq(HARDEN_PAYLOAD)
        ensure
          file.close
        end
      end
    end
  end

  {% if flag?(:freebsd) %}
    it "extract refuses symlinked sources and destinations, and checks the checksum on its descriptor" do
      raw = Bytes.new(100_000) { |i| (i % 7).to_u8 }
      xz = IO::Memory.new
      Process.run("/usr/bin/xz", ["-c"], input: IO::Memory.new(raw), output: xz).success?.should be_true
      image = R::Image.release("15.2")
      with_tmpdir do |dir|
        source = File.join(dir, "image.xz")
        File.write(source, xz.to_slice)
        link = File.join(dir, "link.xz")
        File.symlink(source, link)
        expect_raises(File::Error) { image.extract(link, IO::Memory.new) }
        image.extract(link, IO::Memory.new, follow_symlinks: true).should eq(raw.size)

        victim = File.join(dir, "victim")
        File.write(victim, "PRECIOUS")
        target = File.join(dir, "disk")
        File.symlink(victim, target)
        expect_raises(IO::Error, /symlink/) { image.extract(source, target) }
        File.read(victim).should eq("PRECIOUS")

        plain = File.join(dir, "disk.raw")
        image.extract(source, plain).should eq(raw.size)
        File.info(plain).permissions.value.should eq(0o600)
        File.read(plain).to_slice.should eq(raw)

        wrong = R::Checksum.new(R::Algorithm::Sha256, "1" * 64)
        written = File.join(dir, "never")
        expect_raises(R::ChecksumMismatchError) { image.extract(source, written, checksum: wrong) }
        File.exists?(written).should be_false
        right = R::Checksum.of(IO::Memory.new(xz.to_slice))
        image.extract(source, IO::Memory.new, checksum: right).should eq(raw.size)
      end
    end
  {% end %}
end
