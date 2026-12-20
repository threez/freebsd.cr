require "./spec_helper"

private alias R = FreeBSD::Release

PAYLOAD = Bytes.new(700_000) { |i| ((i * 31) % 251).to_u8 }

# Serves PAYLOAD at /file with Range support, plus redirect, loop, error
# and slow endpoints.
private def handler : Proc(HTTP::Server::Context, Nil)
  ->(context : HTTP::Server::Context) do
    request = context.request
    response = context.response
    case request.path
    when "/file"
      range = request.headers["Range"]?.try(&.match(/bytes=(\d+)-/))
      if range
        start = range[1].to_i
        if start >= PAYLOAD.size
          response.status_code = 416
          response.headers["Content-Range"] = "bytes */#{PAYLOAD.size}"
        else
          response.status_code = 206
          response.headers["Content-Range"] = "bytes #{start}-#{PAYLOAD.size - 1}/#{PAYLOAD.size}"
          response.content_length = PAYLOAD.size - start
          response.write(PAYLOAD[start..])
        end
      else
        response.content_length = PAYLOAD.size
        response.write(PAYLOAD)
      end
    when "/norange"
      response.content_length = PAYLOAD.size
      response.write(PAYLOAD)
    when "/redirect"
      response.redirect("/redirect2")
    when "/redirect2"
      response.redirect("/file", :moved_permanently)
    when "/loop"
      response.redirect("/loop")
    when "/slow"
      sleep 2.seconds
      response.print("late")
    when "/text"
      response.print("hello")
    else
      response.status_code = 404
      response.print("nope")
    end
  end
end

describe FreeBSD::Release::Http do
  it "downloads, following redirects" do
    with_http_server(handler) do |base|
      with_tmpdir do |dir|
        path = File.join(dir, "out")
        R::Http.download("#{base}/redirect", path).should eq(path)
        File.read(path).to_slice.should eq(PAYLOAD)
        File.exists?(path + ".part").should be_false
      end
    end
  end

  it "reports progress up to the total" do
    with_http_server(handler) do |base|
      with_tmpdir do |dir|
        calls = [] of {Int64, Int64?}
        progress = R::Progress.new { |done, total| calls << {done, total}; nil }
        R::Http.download("#{base}/file", File.join(dir, "out"), progress: progress)
        calls.last.should eq({PAYLOAD.size.to_i64, PAYLOAD.size.to_i64})
      end
    end
  end

  it "resumes a partial download with a Range request" do
    with_http_server(handler) do |base|
      with_tmpdir do |dir|
        path = File.join(dir, "out")
        File.write(path + ".part", PAYLOAD[0, 300_000])
        last = nil
        progress = R::Progress.new { |done, total| last = {done, total}; nil }
        R::Http.download("#{base}/file", path, progress: progress)
        File.read(path).to_slice.should eq(PAYLOAD)
        last.should eq({PAYLOAD.size.to_i64, PAYLOAD.size.to_i64})
      end
    end
  end

  it "restarts when the server ignores Range" do
    with_http_server(handler) do |base|
      with_tmpdir do |dir|
        path = File.join(dir, "out")
        File.write(path + ".part", PAYLOAD[0, 1000])
        R::Http.download("#{base}/norange", path)
        File.read(path).to_slice.should eq(PAYLOAD)
      end
    end
  end

  it "accepts a complete .part (416)" do
    with_http_server(handler) do |base|
      with_tmpdir do |dir|
        path = File.join(dir, "out")
        File.write(path + ".part", PAYLOAD)
        R::Http.download("#{base}/file", path)
        File.read(path).to_slice.should eq(PAYLOAD)
      end
    end
  end

  it "ignores a .part with resume: false" do
    with_http_server(handler) do |base|
      with_tmpdir do |dir|
        path = File.join(dir, "out")
        File.write(path + ".part", "garbage")
        R::Http.download("#{base}/file", path, resume: false)
        File.read(path).to_slice.should eq(PAYLOAD)
      end
    end
  end

  it "raises DownloadError with the status" do
    with_http_server(handler) do |base|
      with_tmpdir do |dir|
        error = expect_raises(R::DownloadError, /404/) { R::Http.download("#{base}/missing", File.join(dir, "x")) }
        error.status.should eq(404)
        File.exists?(File.join(dir, "x")).should be_false
      end
    end
  end

  it "stops redirect loops" do
    with_http_server(handler) do |base|
      expect_raises(R::DownloadError, /redirects/) { R::Http.get_string("#{base}/loop", max_redirects: 3) }
    end
  end

  it "times out on a stalled server" do
    with_http_server(handler) do |base|
      started = Time.instant
      expect_raises(R::DownloadError, /timeout/) { R::Http.get_string("#{base}/slow", timeout: 300.milliseconds) }
      (Time.instant - started).should be < 1.5.seconds
    end
  end

  it "fails on refused connections and bad URLs" do
    expect_raises(R::DownloadError) { R::Http.get_string("http://127.0.0.1:1/") }
    expect_raises(R::DownloadError, /unsupported/) { R::Http.get_string("ftp://example.org/x") }
  end

  it "gets strings and sizes" do
    with_http_server(handler) do |base|
      R::Http.get_string("#{base}/text").should eq("hello")
      R::Http.content_length("#{base}/file").should eq(PAYLOAD.size)
    end
  end
end

describe "FreeBSD::Release::Image#download" do
  {% if flag?(:freebsd) %}
    it "downloads, verifies and extracts an image from a mirror" do
      raw = Bytes.new(2_000_000) { |i| (i // 4096 % 5).to_u8 }
      xz = IO::Memory.new
      Process.run("/usr/bin/xz", ["-c"], input: IO::Memory.new(raw), output: xz).success?.should be_true
      name = R::Image.release("15.2", flavor: R::Flavor::CloudInit).file_name
      handler = ->(context : HTTP::Server::Context) do
        case File.basename(context.request.path)
        when name
          context.response.write(xz.to_slice)
        when "CHECKSUM.SHA256"
          context.response.print("SHA256 (#{name}) = #{R::Checksum.of(IO::Memory.new(xz.to_slice)).hex}\n")
        else
          context.response.status_code = 404
        end
      end
      with_http_server(handler) do |base|
        image = R::Image.release("15.2", flavor: R::Flavor::CloudInit, mirror: base)
        image.file_name.should eq(name)
        with_tmpdir do |dir|
          steps = 0
          path = image.download(File.join(dir, "cache"), progress: R::Progress.new { |_, _| steps += 1; nil })
          File.size(path).should eq(xz.size)
          steps.should be > 0
          # A second call reuses the verified file.
          image.download(File.join(dir, "cache")).should eq(path)

          target = File.join(dir, "disk.raw")
          image.extract(path, target).should eq(raw.size)
          File.read(target).to_slice.should eq(raw)

          sink = IO::Memory.new
          image.extract(path, sink)
          sink.to_slice.should eq(raw)
        end
      end
    end

    it "deletes a download that fails verification" do
      handler = ->(context : HTTP::Server::Context) do
        if context.request.path.ends_with?("CHECKSUM.SHA256")
          context.response.print("SHA256 (FreeBSD-15.2-RELEASE-amd64-ufs.raw.xz) = #{"0" * 64}\n")
        else
          context.response.print("not really an image")
        end
      end
      with_http_server(handler) do |base|
        image = R::Image.release("15.2", mirror: base)
        with_tmpdir do |dir|
          expect_raises(R::ChecksumMismatchError) { image.download(dir) }
          Dir.children(dir).should be_empty
          # Without verification the download is kept.
          image.download(dir, verify: false)
          File.exists?(File.join(dir, image.file_name)).should be_true
        end
      end
    end

    it "extracts nothing from a corrupt xz" do
      with_tmpdir do |dir|
        path = File.join(dir, "bad.xz")
        File.write(path, Bytes.new(5000) { |i| (i % 256).to_u8 })
        expect_raises(FreeBSD::Archive::ReadError) do
          R::Image.release("15.2").extract(path, IO::Memory.new)
        end
      end
    end
  {% else %}
    pending "requires FreeBSD"
  {% end %}
end
