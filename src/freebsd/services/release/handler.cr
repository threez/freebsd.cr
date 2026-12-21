require "uri"

module FreeBSD::Services::Release
  # The release service. Wraps `::FreeBSD::Release::Image`,
  # `::FreeBSD::Release::Http` and `::FreeBSD::Release::Files`; the
  # download, resume, checksum and rename logic is theirs.
  #
  # **An empty configuration allows nothing**: no mirror, no version, no
  # branch, no bytes.
  #
  # ```
  # class MyRelease < FreeBSD::Services::Release::Server
  #   def initialize
  #     super(mirrors: ["https://download.freebsd.org"], versions: /15\.\d+/,
  #       branches: ["RELEASE"], max_bytes: 8_i64 << 30)
  #   end
  # end
  # ```
  class Server < Api::Handler
    # Raised by the URL check when a request (or a redirect) leaves the
    # configured mirrors.
    private class HostDenied < Exception
    end

    ARCHS = {"amd64" => ::FreeBSD::Release::Arch::Amd64, "aarch64" => ::FreeBSD::Release::Arch::Aarch64,
             "riscv64" => ::FreeBSD::Release::Arch::Riscv64}
    FLAVORS      = {"plain" => ::FreeBSD::Release::Flavor::Plain, "cloudinit" => ::FreeBSD::Release::Flavor::CloudInit}
    FILE_SYSTEMS = {"ufs" => ::FreeBSD::Release::Fs::Ufs, "zfs" => ::FreeBSD::Release::Fs::Zfs}
    FORMATS      = {"raw" => ::FreeBSD::Release::DiskFormat::Raw, "qcow2" => ::FreeBSD::Release::DiskFormat::Qcow2,
                    "vhd" => ::FreeBSD::Release::DiskFormat::Vhd, "vmdk" => ::FreeBSD::Release::DiskFormat::Vmdk}

    getter mirrors : Array(String)
    @hosts : Array(String)
    @url_check : ::FreeBSD::Release::UrlCheck
    getter versions : Regex?
    getter branches : Array(String)
    getter max_bytes : Int64
    getter timeout : Time::Span
    getter deadline : Time::Span
    getter max_redirects : Int32

    # *mirrors*: base URLs (`https://host[:port][/path]`, nothing else: no
    # user info, query or fragment); the first is the default. Requests
    # and every redirect they meet must go to the host and port of one of
    # them, over https. *versions*: the whole version (`15.2`) must match.
    # *branches*: `RELEASE`, `BETA1`, ... *max_bytes*: the size of one
    # download (compressed), also checked against the server's announced
    # length. *timeout* applies to connecting and to each read, *deadline*
    # to a whole download.
    def initialize(*, mirrors : Array(String) = [] of String, @versions : Regex? = nil,
                   branches : Array(String) = [] of String, @max_bytes : Int64 = 0_i64,
                   @timeout : Time::Span = 30.seconds, @deadline : Time::Span = 1.hour, @max_redirects : Int32 = 4)
      @mirrors = mirrors.map { |mirror| self.class.validate_mirror(mirror) }
      @branches = branches.dup
      @hosts = @mirrors.map { |mirror| self.class.host_key(URI.parse(mirror)) }
      @url_check = ::FreeBSD::Release::UrlCheck.new { |url| check_url(url) }
    end

    # *mirror* without a trailing slash; `ArgumentError` unless it is a
    # plain https base URL.
    def self.validate_mirror(mirror : String) : String
      uri = URI.parse(mirror)
      host = uri.host
      plain = uri.scheme == "https" && !host.to_s.empty? && uri.user.nil? && uri.password.nil? &&
              uri.query.nil? && uri.fragment.nil?
      raise ArgumentError.new("a mirror must be a plain https URL: #{mirror.inspect}") unless plain
      mirror.chomp('/')
    end

    # :nodoc:
    def self.host_key(uri : URI) : String
      "#{uri.host.to_s.downcase}:#{uri.port || 443}"
    end

    def image_url(spec : ImageSpec) : String
      image_for(spec).url
    end

    def fetch(spec : ImageSpec, dest : IO::FileDescriptor, verify : Bool) : FetchResult
      image = image_for(spec)
      check_directory(dest)
      raise Api::Denied.new(what: "max_bytes") if @max_bytes <= 0
      download_guard do
        expected = verify ? image.fetch_checksum(timeout: @timeout, url_check: @url_check) : nil
        progress = ::FreeBSD::Release::Progress.new do |done, total|
          emit_progress(done.to_u64, (total || 0_i64).to_u64)
          nil
        end
        file = image.download_file_at(dest.fd, verify: false, checksum: expected, timeout: @timeout,
          max_redirects: @max_redirects, progress: progress, max_bytes: @max_bytes, deadline: @deadline,
          url_check: @url_check)
        begin
          sha256 = expected.try(&.hex) || ::FreeBSD::Release::Checksum.of(file).hex
          FetchResult.new(image.file_name, file.info.size.to_u64, sha256)
        ensure
          file.close
        end
      end
    end

    def verify(dir : IO::FileDescriptor, file_name : String, sha256 : String) : FetchResult
      image = begin
        ::FreeBSD::Release::Image.parse(file_name)
      rescue ::FreeBSD::Release::ParseError
        raise Api::Denied.new(what: "file_name")
      end
      raise Api::Denied.new(what: "file_name") unless image.file_name == file_name
      check_allowed(image.version, image.branch)
      raise Api::Denied.new(what: "sha256") unless sha256.matches?(/\A[0-9a-fA-F]{64}\z/)
      check_directory(dir)
      file = ::FreeBSD::Release::Files.open_regular(dir.fd, file_name) || raise Api::NotFound.new(file_name: file_name)
      begin
        expected = ::FreeBSD::Release::Checksum.new(::FreeBSD::Release::Algorithm::Sha256, sha256)
        actual = ::FreeBSD::Release::Checksum.of(file)
        raise Api::ChecksumMismatch.new(file_name: file_name) unless actual == expected
        FetchResult.new(file_name, file.info.size.to_u64, actual.hex)
      ensure
        file.close
      end
    end

    # The image of *spec*, after the allow-lists.
    private def image_for(spec : ImageSpec) : ::FreeBSD::Release::Image
      check_allowed(spec.version, spec.branch)
      arch = ARCHS[spec.arch]? || raise Api::Denied.new(what: "arch")
      flavor = FLAVORS[spec.flavor]? || raise Api::Denied.new(what: "flavor")
      fs = FILE_SYSTEMS[spec.fs]? || raise Api::Denied.new(what: "fs")
      format = FORMATS[spec.format]? || raise Api::Denied.new(what: "format")
      begin
        ::FreeBSD::Release::Image.new(spec.version, spec.branch, arch, flavor, fs, format, mirror_for(spec))
      rescue ::FreeBSD::Release::ParseError
        raise Api::Denied.new(what: "version")
      end
    end

    # The configured mirror *spec* names (the first one when it names none).
    private def mirror_for(spec : ImageSpec) : String
      return @mirrors.first? || raise Api::Denied.new(what: "mirror") if spec.mirror.empty?
      wanted = spec.mirror.chomp('/')
      @mirrors.find { |known| known == wanted } || raise Api::Denied.new(what: "mirror")
    end

    private def check_allowed(version : String, branch : String) : Nil
      pattern = @versions
      matched = pattern && pattern.match(version)
      unless matched && matched.begin == 0 && matched.end == version.size
        raise Api::Denied.new(what: "version")
      end
      raise Api::Denied.new(what: "branch") unless @branches.includes?(branch)
    end

    private def check_directory(file : IO::FileDescriptor) : Nil
      stat = uninitialized LibC::Stat
      unless LibC.fstat(file.fd, pointerof(stat)) == 0 && ::FreeBSD::SafeFS.directory?(stat)
        raise Api::BadDestination.new
      end
    end

    # Every URL the downloader is about to request, redirects included.
    private def check_url(url : String) : Nil
      uri = URI.parse(url)
      unless uri.scheme == "https" && uri.user.nil? && uri.password.nil? && @hosts.includes?(self.class.host_key(uri))
        raise HostDenied.new
      end
    end

    # Library errors as the declared service errors; the message of a
    # library error (a URL, a socket error) does not cross the edge.
    private def download_guard(& : -> T) : T forall T
      yield
    rescue HostDenied
      raise Api::Denied.new(what: "host")
    rescue ex : ::FreeBSD::Release::ChecksumMismatchError
      raise Api::ChecksumMismatch.new(file_name: ex.file_name)
    rescue ex : ::FreeBSD::Release::DownloadError
      raise Api::DownloadFailed.new(status: ex.status || 0)
    rescue ::FreeBSD::Release::Error
      raise Api::DownloadFailed.new(status: 0)
    end
  end
end
