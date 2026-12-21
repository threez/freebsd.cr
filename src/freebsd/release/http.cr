require "http/client"
require "uri"
require "../safe_fs"
require "./files"

module FreeBSD::Release
  # Progress callback: bytes done (including a resumed prefix) and the
  # total when the server told it.
  alias Progress = Int64, Int64? -> Nil

  # Called with every URL before it is requested, the first one and each
  # redirect target; raise (`DownloadError`) to refuse it. The service
  # (`Services::Release`) uses it to pin the mirror host and `https`.
  alias UrlCheck = String -> Nil

  # A small HTTP(S) downloader: redirects, resume, progress, timeouts.
  #
  # Safety properties (THREAT.md, CORE-7 / PKG-3 / PKG-4 / PKG-5):
  #
  # - a redirect from `https` to `http` is refused (`DownloadError`); an
  #   `http://` URL given by the caller is fetched as given, which proves
  #   nothing about the data (see the module documentation about the
  #   unsigned CHECKSUM files),
  # - bodies are capped (`max_bytes:`; a CHECKSUM file 1 MiB, a download
  #   16 GiB by default) and may be given a total `deadline:`,
  # - the `.part` file is created exclusively (mode 0600, never through a
  #   symlink) or resumed only when we own it; it is verified through the
  #   same descriptor it was written with and then renamed into place.
  module Http
    DEFAULT_REDIRECTS = 8
    DEFAULT_TIMEOUT   = 30.seconds
    # Cap for `get_string` (CHECKSUM files are a few KiB).
    DEFAULT_MAX_STRING = 1_i64 * 1024 * 1024
    # Cap for `download` (the largest VM images are a few GiB compressed).
    DEFAULT_MAX_DOWNLOAD = 16_i64 * 1024 * 1024 * 1024
    USER_AGENT           = "freebsd.cr"
    REDIRECTS            = {301, 302, 303, 307, 308}

    # GETs *url* following redirects and yields the final response (also
    # for error statuses; the caller checks `status`). *timeout* applies to
    # connecting and to each read, so a stalled server fails instead of
    # hanging. Raises `DownloadError` on connection failures, timeouts, too
    # many redirects and a redirect from `https` to `http`.
    def self.get(url : String, headers : HTTP::Headers = HTTP::Headers.new, *,
                 timeout : Time::Span = DEFAULT_TIMEOUT, max_redirects : Int = DEFAULT_REDIRECTS,
                 method : String = "GET", url_check : UrlCheck? = nil, & : HTTP::Client::Response ->) : Nil
      current = url
      secure = false
      (max_redirects + 1).times do
        uri = URI.parse(current)
        unless uri.scheme.in?("http", "https") && uri.host
          raise DownloadError.new("unsupported URL #{current.inspect}", current)
        end
        if secure && uri.scheme == "http"
          raise DownloadError.new("refusing redirect from https to http: #{current}", current)
        end
        url_check.try &.call(current)
        secure = uri.scheme == "https"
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

    # The body of *url* as a String (CHECKSUM files, ...). `DownloadError`
    # when it is larger than *max_bytes* or takes longer than *deadline*.
    def self.get_string(url : String, *, timeout : Time::Span = DEFAULT_TIMEOUT,
                        max_redirects : Int = DEFAULT_REDIRECTS, max_bytes : Int = DEFAULT_MAX_STRING,
                        deadline : Time::Span? = nil, url_check : UrlCheck? = nil) : String
      body = nil
      started = Time.instant
      get(url, timeout: timeout, max_redirects: max_redirects, url_check: url_check) do |response|
        unless response.success?
          raise DownloadError.new("GET #{url}: HTTP #{response.status_code}", url, response.status_code)
        end
        check_length(response, max_bytes, url)
        memory = IO::Memory.new
        buffer = Bytes.new(16 * 1024)
        while (count = response.body_io.read(buffer)) > 0
          memory.write(buffer[0, count])
          check_limits(memory.bytesize.to_i64, max_bytes, started, deadline, url)
        end
        body = memory.to_s
      end
      body || raise DownloadError.new("GET #{url}: no body", url)
    end

    # The size of *url* from a HEAD request, nil when the server sends no
    # Content-Length.
    def self.content_length(url : String, *, timeout : Time::Span = DEFAULT_TIMEOUT,
                            max_redirects : Int = DEFAULT_REDIRECTS, url_check : UrlCheck? = nil) : Int64?
      length = nil
      get(url, timeout: timeout, max_redirects: max_redirects, method: "HEAD", url_check: url_check) do |response|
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
    # means the part is complete already; a 206 whose `Content-Range` does
    # not start at our offset is an error). The part is only reused when it
    # is a regular file owned by this process's user that no one else can
    # write; otherwise it is replaced. *progress* is called with the bytes
    # done and the total, at most every 100 ms and at the end.
    #
    # *max_bytes* caps the file size (checked against `Content-Length`
    # first), *deadline* the total time. With *checksum* the file is
    # verified before it is renamed into place; a mismatch deletes the part
    # and raises `ChecksumMismatchError`. Returns *path*.
    def self.download(url : String, path : String, *, resume : Bool = true,
                      timeout : Time::Span = DEFAULT_TIMEOUT, max_redirects : Int = DEFAULT_REDIRECTS,
                      progress : Progress? = nil, max_bytes : Int = DEFAULT_MAX_DOWNLOAD,
                      deadline : Time::Span? = nil, checksum : Checksum? = nil, url_check : UrlCheck? = nil) : String
      download_file(url, path, resume: resume, timeout: timeout, max_redirects: max_redirects,
        progress: progress, max_bytes: max_bytes, deadline: deadline, checksum: checksum, url_check: url_check).close
      path
    end

    # Like `download`, and returns the finished file as a read-only
    # descriptor at position 0. It is the very file that was written and
    # (with *checksum*) verified: hand it on (`Image#extract`) instead of
    # opening *path* again, which another user of the directory could have
    # swapped meanwhile. The caller closes it.
    def self.download_file(url : String, path : String, *, resume : Bool = true,
                           timeout : Time::Span = DEFAULT_TIMEOUT, max_redirects : Int = DEFAULT_REDIRECTS,
                           progress : Progress? = nil, max_bytes : Int = DEFAULT_MAX_DOWNLOAD,
                           deadline : Time::Span? = nil, checksum : Checksum? = nil,
                           url_check : UrlCheck? = nil) : IO::FileDescriptor
      SafeFS.with_parent(nil, path) do |dir, name|
        download_file_at(url, dir, name, resume: resume, timeout: timeout, max_redirects: max_redirects,
          progress: progress, max_bytes: max_bytes, deadline: deadline, checksum: checksum, url_check: url_check)
      end
    end

    # Like `download_file`, with the target given as a directory descriptor
    # *dir* and a plain file *name* in it (no `/`): the file and its `.part`
    # are created, resumed, verified and renamed relative to *dir* only, so
    # no path is ever resolved. *dir* is not closed.
    def self.download_file_at(url : String, dir : Int32, name : String, *, resume : Bool = true,
                              timeout : Time::Span = DEFAULT_TIMEOUT, max_redirects : Int = DEFAULT_REDIRECTS,
                              progress : Progress? = nil, max_bytes : Int = DEFAULT_MAX_DOWNLOAD,
                              deadline : Time::Span? = nil, checksum : Checksum? = nil,
                              url_check : UrlCheck? = nil) : IO::FileDescriptor
      Files.check_name!(name)
      part_name = name + ".part"
      part, offset = Files.open_part(dir, part_name, resume, url)
      begin
        fetch_into(url, part, offset, part_name, dir, timeout, max_redirects, progress, max_bytes, deadline, url_check)
        part.flush
        part.fsync
        verify_part(part, checksum, name, progress, dir, part_name)
        finish(part, dir, part_name, name, url)
      rescue ex
        # Nothing was received: do not leave an empty part behind.
        discard(dir, part_name) if part.info.size == 0
        raise ex
      ensure
        part.close
      end
    end

    private def self.fetch_into(url : String, part : IO::FileDescriptor, offset : Int64, part_name : String, dir : Int32,
                                timeout : Time::Span, max_redirects : Int, progress : Progress?,
                                max_bytes : Int, deadline : Time::Span?, url_check : UrlCheck?) : Nil
      headers = HTTP::Headers.new
      headers["Range"] = "bytes=#{offset}-" if offset > 0
      started = Time.instant
      get(url, headers, timeout: timeout, max_redirects: max_redirects, url_check: url_check) do |response|
        case response.status_code
        when 200, 206
          if response.status_code == 206
            start = response.headers["Content-Range"]?.try(&.match(/\Abytes (\d+)-/)).try(&.[1].to_i64?)
            unless start == offset
              discard(dir, part_name)
              raise DownloadError.new("GET #{url}: 206 with Content-Range starting at #{start.inspect}, expected #{offset}; partial file discarded", url, 206)
            end
          elsif offset > 0
            Files.truncate(part)
            offset = 0_i64
          end
          total = total_size(response, offset)
          if total && total > max_bytes
            discard(dir, part_name)
            raise DownloadError.new("GET #{url}: #{total} bytes exceed the limit of #{max_bytes}", url)
          end
          begin
            copy(response.body_io, part, offset, total, progress, max_bytes.to_i64, started, deadline, url)
          rescue ex : DownloadError
            discard(dir, part_name) if ex.message.try(&.includes?("limit of"))
            raise ex
          end
        when 416
          # Range not satisfiable: the part is complete (or longer than
          # the file: start over).
          size = response.headers["Content-Range"]?.try(&.match(/\*\/(\d+)/)).try(&.[1].to_i64)
          unless size == offset
            discard(dir, part_name)
            raise DownloadError.new("GET #{url}: HTTP 416, partial file discarded; retry", url, 416)
          end
          progress.try &.call(offset, offset)
        else
          raise DownloadError.new("GET #{url}: HTTP #{response.status_code}", url, response.status_code)
        end
      end
    end

    # Hashes the part through the descriptor it was written with.
    private def self.verify_part(part : IO::FileDescriptor, checksum : Checksum?, name : String,
                                 progress : Progress?, dir : Int32, part_name : String) : Nil
      return unless checksum
      total = part.info.size
      part.rewind
      actual = Checksum.of(part, checksum.algorithm) { |done| progress.try &.call(done, total) }
      return if actual == checksum
      discard(dir, part_name)
      raise ChecksumMismatchError.new(name, checksum.hex, actual.hex)
    end

    # Renames the verified part into place and returns a read-only
    # descriptor of the same inode (`DownloadError` when the name does not
    # lead to the inode we wrote: someone replaced it).
    private def self.finish(part : IO::FileDescriptor, dir : Int32, part_name : String, name : String, url : String) : IO::FileDescriptor
      identity = Files.identity(part)
      current = SafeFS.lstat(dir, part_name)
      unless current && Files.identity_of?(current, identity)
        raise DownloadError.new("#{part_name} was replaced during the download", url)
      end
      if SafeFS::LibSafeFS.renameat(dir, part_name, dir, name) != 0
        raise DownloadError.new("rename #{part_name} to #{name}: #{Errno.value.message}", url)
      end
      result = Files.open_regular(dir, name)
      unless result && Files.identity(result) == identity
        result.try &.close
        raise DownloadError.new("#{name} was replaced after the download", url)
      end
      result
    end

    private def self.discard(dir : Int32, part_name : String) : Nil
      SafeFS::LibSafeFS.unlinkat(dir, part_name, 0)
    end

    private def self.check_length(response : HTTP::Client::Response, max_bytes : Int, url : String) : Nil
      length = response.headers["Content-Length"]?.try(&.to_i64?)
      if length && length > max_bytes
        raise DownloadError.new("GET #{url}: Content-Length #{length} exceeds the limit of #{max_bytes}", url)
      end
    end

    private def self.check_limits(size : Int64, max_bytes : Int, started : Time::Instant, deadline : Time::Span?, url : String) : Nil
      if size > max_bytes
        raise DownloadError.new("GET #{url}: more than the limit of #{max_bytes} bytes", url)
      end
      if deadline && Time.instant - started > deadline
        raise DownloadError.new("timeout: #{url} not finished within #{deadline}", url)
      end
    end

    private def self.total_size(response : HTTP::Client::Response, offset : Int64) : Int64?
      if range = response.headers["Content-Range"]?.try(&.match(/\/(\d+)\z/))
        range[1].to_i64
      elsif length = response.headers["Content-Length"]?.try(&.to_i64?)
        offset + length
      end
    end

    private def self.copy(source : IO, sink : IO, done : Int64, total : Int64?, progress : Progress?,
                          max_bytes : Int64, started : Time::Instant, deadline : Time::Span?, url : String) : Nil
      buffer = Bytes.new(64 * 1024)
      last = Time.instant - 1.second
      while (count = source.read(buffer)) > 0
        sink.write(buffer[0, count])
        done += count
        check_limits(done, max_bytes, started, deadline, url)
        if total && done > total
          raise DownloadError.new("GET #{url}: more data than the announced #{total} bytes", url)
        end
        if progress && Time.instant - last >= 100.milliseconds
          last = Time.instant
          progress.call(done, total)
        end
      end
      progress.try &.call(done, total)
      if total && done != total
        raise DownloadError.new("short download: #{done} of #{total} bytes", url)
      end
    end
  end
end
