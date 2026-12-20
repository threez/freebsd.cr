require "http/client"
require "uri"

module FreeBSD::Release
  # Progress callback: bytes done (including a resumed prefix) and the
  # total when the server told it.
  alias Progress = Int64, Int64? -> Nil

  # A small HTTP(S) downloader: redirects, resume, progress, timeouts.
  module Http
    DEFAULT_REDIRECTS = 8
    DEFAULT_TIMEOUT   = 30.seconds
    USER_AGENT        = "freebsd.cr"
    REDIRECTS         = {301, 302, 303, 307, 308}

    # GETs *url* following redirects and yields the final response (also
    # for error statuses; the caller checks `status`). *timeout* applies to
    # connecting and to each read, so a stalled server fails instead of
    # hanging. Raises `DownloadError` on connection failures, timeouts and
    # too many redirects.
    def self.get(url : String, headers : HTTP::Headers = HTTP::Headers.new, *,
                 timeout : Time::Span = DEFAULT_TIMEOUT, max_redirects : Int = DEFAULT_REDIRECTS,
                 method : String = "GET", & : HTTP::Client::Response ->) : Nil
      current = url
      (max_redirects + 1).times do
        uri = URI.parse(current)
        unless uri.scheme.in?("http", "https") && uri.host
          raise DownloadError.new("unsupported URL #{current.inspect}", current)
        end
        target = nil
        begin
          client = HTTP::Client.new(uri)
          client.connect_timeout = timeout
          client.read_timeout = timeout
          client.write_timeout = timeout
          request_headers = headers.dup
          request_headers["User-Agent"] = USER_AGENT unless request_headers.has_key?("User-Agent")
          path = uri.request_target
          client.exec(method, path, request_headers) do |response|
            if REDIRECTS.includes?(response.status_code) && (location = response.headers["Location"]?)
              target = uri.resolve(location).to_s
            else
              yield response
              return
            end
          end
        rescue ex : DownloadError
          raise ex
        rescue ex : IO::TimeoutError
          raise DownloadError.new("timeout fetching #{current}", current, nil, ex)
        rescue ex : IO::Error | Socket::Error | OpenSSL::Error
          raise DownloadError.new("fetching #{current}: #{ex.message}", current, nil, ex)
        ensure
          client.try &.close
        end
        current = target || raise DownloadError.new("redirect without target", current)
      end
      raise DownloadError.new("more than #{max_redirects} redirects fetching #{url}", url)
    end

    # The body of *url* as a String (CHECKSUM files, ...).
    def self.get_string(url : String, *, timeout : Time::Span = DEFAULT_TIMEOUT,
                        max_redirects : Int = DEFAULT_REDIRECTS) : String
      body = nil
      get(url, timeout: timeout, max_redirects: max_redirects) do |response|
        unless response.success?
          raise DownloadError.new("GET #{url}: HTTP #{response.status_code}", url, response.status_code)
        end
        body = response.body_io.gets_to_end
      end
      body || raise DownloadError.new("GET #{url}: no body", url)
    end

    # The size of *url* from a HEAD request, nil when the server sends no
    # Content-Length.
    def self.content_length(url : String, *, timeout : Time::Span = DEFAULT_TIMEOUT,
                            max_redirects : Int = DEFAULT_REDIRECTS) : Int64?
      length = nil
      get(url, timeout: timeout, max_redirects: max_redirects, method: "HEAD") do |response|
        unless response.success?
          raise DownloadError.new("HEAD #{url}: HTTP #{response.status_code}", url, response.status_code)
        end
        length = response.headers["Content-Length"]?.try(&.to_i64?)
      end
      length
    end

    # Downloads *url* to *path*. The data lands in `path.part` first and is
    # renamed when complete, so *path* is never half written. With
    # `resume: true` an existing `path.part` is continued with a Range
    # request (a server that answers 200 instead restarts the file; 416
    # means the part is complete already). *progress* is called with the
    # bytes done and the total, at most every 100 ms and at the end.
    # Returns *path*.
    def self.download(url : String, path : String, *, resume : Bool = true,
                      timeout : Time::Span = DEFAULT_TIMEOUT, max_redirects : Int = DEFAULT_REDIRECTS,
                      progress : Progress? = nil) : String
      part = path + ".part"
      offset = resume && File.file?(part) ? File.size(part).to_i64 : 0_i64
      headers = HTTP::Headers.new
      headers["Range"] = "bytes=#{offset}-" if offset > 0
      File.delete?(part) if offset == 0

      get(url, headers, timeout: timeout, max_redirects: max_redirects) do |response|
        case response.status_code
        when 200, 206
          append = response.status_code == 206 && offset > 0
          total = total_size(response, append ? offset : 0_i64)
          done = append ? offset : 0_i64
          File.open(part, append ? "a" : "w") do |file|
            copy(response.body_io, file, done, total, progress)
          end
        when 416
          # Range not satisfiable: the part is complete (or longer than
          # the file: start over).
          size = response.headers["Content-Range"]?.try(&.match(/\*\/(\d+)/)).try(&.[1].to_i64)
          unless size == offset
            File.delete?(part)
            raise DownloadError.new("GET #{url}: HTTP 416, partial file discarded; retry", url, 416)
          end
          progress.try &.call(offset, offset)
        else
          raise DownloadError.new("GET #{url}: HTTP #{response.status_code}", url, response.status_code)
        end
      end
      File.rename(part, path)
      path
    end

    private def self.total_size(response : HTTP::Client::Response, offset : Int64) : Int64?
      if range = response.headers["Content-Range"]?.try(&.match(/\/(\d+)\z/))
        range[1].to_i64
      elsif length = response.headers["Content-Length"]?.try(&.to_i64?)
        offset + length
      end
    end

    private def self.copy(source : IO, sink : IO, done : Int64, total : Int64?, progress : Progress?) : Nil
      buffer = Bytes.new(64 * 1024)
      last = Time.instant - 1.second
      while (count = source.read(buffer)) > 0
        sink.write(buffer[0, count])
        done += count
        if progress && Time.instant - last >= 100.milliseconds
          last = Time.instant
          progress.call(done, total)
        end
      end
      progress.try &.call(done, total)
      if total && done != total
        raise DownloadError.new("short download: #{done} of #{total} bytes", "")
      end
    end
  end
end
