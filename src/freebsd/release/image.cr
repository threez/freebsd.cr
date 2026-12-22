module FreeBSD::Release
  # CPU architectures with VM images. The mirror directory and the tag in
  # the file name differ for some (`aarch64` / `arm64-aarch64`).
  enum Arch
    Amd64
    Aarch64
    Riscv64

    # The directory below `VM-IMAGES/<release>/`.
    def directory : String
      case self
      in .amd64?   then "amd64"
      in .aarch64? then "aarch64"
      in .riscv64? then "riscv64"
      end
    end

    # The tag in the image file name.
    def file_tag : String
      case self
      in .amd64?   then "amd64"
      in .aarch64? then "arm64-aarch64"
      in .riscv64? then "riscv-riscv64"
      end
    end

    def self.from_file_tag?(tag : String) : Arch?
      values.find { |arch| arch.file_tag == tag }
    end
  end

  # The cloud-init flavor: `BASIC-CLOUDINIT` images run nuageinit at first
  # boot (amd64 and aarch64 only); plain images do not.
  enum Flavor
    Plain
    CloudInit

    def tag : String
      cloud_init? ? "-BASIC-CLOUDINIT" : ""
    end
  end

  # The root file system of the image.
  enum Fs
    Ufs
    Zfs
  end

  # The disk image format (all are served xz compressed). Not every
  # combination exists (vhd and vmdk have no CLOUDINIT flavor).
  enum DiskFormat
    Raw
    Qcow2
    Vhd
    Vmdk
  end

  # A VM image on download.freebsd.org: builds file names and URLs.
  #
  # ```
  # image = FreeBSD::Release::Image.release("15.2", flavor: FreeBSD::Release::Flavor::CloudInit)
  # image.file_name # => "FreeBSD-15.2-RELEASE-amd64-BASIC-CLOUDINIT-ufs.raw.xz"
  # image.url       # => "https://download.freebsd.org/releases/VM-IMAGES/15.2-RELEASE/amd64/Latest/FreeBSD-15.2-RELEASE-..."
  # image.checksum_url
  # ```
  struct Image
    DEFAULT_MIRROR = "https://download.freebsd.org"
    NAME_PATTERN   = /\AFreeBSD-([0-9]+\.[0-9]+)-([A-Z]+[0-9]*)-(amd64|arm64-aarch64|riscv-riscv64)(-BASIC-CLOUDINIT)?(?:-[0-9]{8}-[0-9a-f]+-[0-9]+)?-(ufs|zfs)\.(raw|qcow2|vhd|vmdk)\.xz\z/

    # `"15.2"`
    getter version : String
    # `"RELEASE"`, `"STABLE"`, `"CURRENT"`, or a pre-release (`"BETA1"`, `"RC2"`).
    getter branch : String
    getter arch : Arch
    getter flavor : Flavor
    getter fs : Fs
    getter format : DiskFormat
    # Base URL of the mirror, without trailing slash.
    getter mirror : String

    def initialize(@version : String, @branch : String = "RELEASE", @arch : Arch = Arch::Amd64,
                   @flavor : Flavor = Flavor::Plain, @fs : Fs = Fs::Ufs, @format : DiskFormat = DiskFormat::Raw,
                   mirror : String = DEFAULT_MIRROR)
      @mirror = mirror.chomp('/')
      raise ParseError.new("invalid version #{@version.inspect}") unless @version.matches?(/\A[0-9]+\.[0-9]+\z/)
      raise ParseError.new("invalid branch #{@branch.inspect}") unless @branch.matches?(/\A[A-Z]+[0-9]*\z/)
    end

    # A RELEASE image (`releases/VM-IMAGES/<version>-RELEASE`).
    def self.release(version : String, **options) : Image
      new(version, "RELEASE", **options)
    end

    # A STABLE snapshot (`snapshots/VM-IMAGES/<version>-STABLE`, latest build).
    def self.stable(version : String, **options) : Image
      new(version, "STABLE", **options)
    end

    # A CURRENT snapshot (`snapshots/VM-IMAGES/<version>-CURRENT`, latest build).
    def self.current(version : String, **options) : Image
      new(version, "CURRENT", **options)
    end

    # Parses a published image file name
    # (`FreeBSD-15.2-RELEASE-amd64-BASIC-CLOUDINIT-ufs.raw.xz`); a snapshot
    # build stamp in it is dropped.
    def self.parse(file_name : String, mirror : String = DEFAULT_MIRROR) : Image
      match = NAME_PATTERN.match(File.basename(file_name)) ||
              raise ParseError.new("not a FreeBSD VM image name: #{file_name.inspect}")
      new(match[1], match[2], Arch.from_file_tag?(match[3]) || raise(ParseError.new("unknown architecture #{match[3]}")),
        match[4]? ? Flavor::CloudInit : Flavor::Plain,
        Fs.parse(match[5]), DiskFormat.parse(match[6]), mirror)
    end

    # `"15.2-RELEASE"`
    def release_name : String
      "#{version}-#{branch}"
    end

    # STABLE and CURRENT live under `snapshots/`, releases (and BETA/RC)
    # under `releases/`.
    def snapshot? : Bool
      branch.in?("STABLE", "CURRENT")
    end

    # `"FreeBSD-15.2-RELEASE-amd64-BASIC-CLOUDINIT-ufs.raw.xz"`
    def file_name : String
      "FreeBSD-#{release_name}-#{arch.file_tag}#{flavor.tag}-#{fs.to_s.downcase}.#{format.to_s.downcase}.xz"
    end

    # The file name without `.xz` (what extraction produces).
    def raw_file_name : String
      file_name.rchop(".xz")
    end

    # The directory holding the image and its CHECKSUM files.
    def directory_url : String
      "#{mirror}/#{snapshot? ? "snapshots" : "releases"}/VM-IMAGES/#{release_name}/#{arch.directory}/Latest"
    end

    # The image URL.
    def url : String
      "#{directory_url}/#{file_name}"
    end

    # The URL of CHECKSUM.SHA256 or CHECKSUM.SHA512 of the directory, which
    # lists all images of it.
    def checksum_url(algorithm : Algorithm = Algorithm::Sha256) : String
      "#{directory_url}/#{checksum_file_name(algorithm)}"
    end

    def checksum_file_name(algorithm : Algorithm = Algorithm::Sha256) : String
      "CHECKSUM.#{algorithm.label}"
    end

    # Fetches and parses the CHECKSUM file. **Not signed**: see the module
    # documentation; only TLS vouches for it.
    def fetch_checksums(algorithm : Algorithm = Algorithm::Sha256, *, timeout : Time::Span = Http::DEFAULT_TIMEOUT,
                        url_check : UrlCheck? = nil) : Checksums
      Checksums.parse(Http.get_string(checksum_url(algorithm), timeout: timeout, url_check: url_check))
    end

    # The checksum of this image from the mirror's CHECKSUM file.
    def fetch_checksum(algorithm : Algorithm = Algorithm::Sha256, *, timeout : Time::Span = Http::DEFAULT_TIMEOUT,
                       url_check : UrlCheck? = nil) : Checksum
      fetch_checksums(algorithm, timeout: timeout, url_check: url_check)[file_name]
    end

    # The compressed size on the mirror (HEAD), nil when unknown.
    def size(*, timeout : Time::Span = Http::DEFAULT_TIMEOUT, url_check : UrlCheck? = nil) : Int64?
      Http.content_length(url, timeout: timeout, url_check: url_check)
    end

    # Downloads the image into *directory* (created with mode 0700 when
    # missing) and verifies it against the mirror's CHECKSUM file; returns
    # its path. A file already there that verifies is reused. A partial
    # download (`<file>.part`, only reused when we own it, see
    # `Http.download`) is resumed. A file that fails verification is never
    # put in place: `ChecksumMismatchError`.
    #
    # `verify: false` skips the checksum (and the CHECKSUM request): the data
    # is then exactly what the server sent. The CHECKSUM file itself is
    # fetched from the same mirror and is not signed, so verification
    # detects corruption only, not a malicious mirror (see the module
    # documentation); pin *checksum* yourself for that. *progress* gets
    # (bytes done, total) as for `Http.download`; during verification of a
    # finished file it gets the bytes hashed with the compressed size as the
    # total. *max_bytes* caps the size of the download, *deadline* bounds its
    # total time.
    #
    # The path is only a name: to unpack exactly the file that was verified,
    # use `#download_file` (or `#extract(..., checksum:)`).
    def download(directory : String, *, verify : Bool = true, resume : Bool = true,
                 timeout : Time::Span = Http::DEFAULT_TIMEOUT, max_redirects : Int = Http::DEFAULT_REDIRECTS,
                 checksum : Checksum? = nil, progress : Progress? = nil,
                 max_bytes : Int = Http::DEFAULT_MAX_DOWNLOAD, deadline : Time::Span? = nil,
                 url_check : UrlCheck? = nil) : String
      download_file(directory, verify: verify, resume: resume, timeout: timeout, max_redirects: max_redirects,
        checksum: checksum, progress: progress, max_bytes: max_bytes, deadline: deadline, url_check: url_check).close
      File.join(directory, file_name)
    end

    # Like `#download`, and returns the verified file as an open read-only
    # descriptor at position 0: the same file that was hashed, so nobody who
    # can write to the directory can swap it before it is used. Pass it to
    # `Image.decompress`. The caller closes it.
    def download_file(directory : String, *, verify : Bool = true, resume : Bool = true,
                      timeout : Time::Span = Http::DEFAULT_TIMEOUT, max_redirects : Int = Http::DEFAULT_REDIRECTS,
                      checksum : Checksum? = nil, progress : Progress? = nil,
                      max_bytes : Int = Http::DEFAULT_MAX_DOWNLOAD, deadline : Time::Span? = nil,
                      url_check : UrlCheck? = nil) : IO::FileDescriptor
      Dir.mkdir_p(directory, 0o700)
      path = File.join(directory, file_name)
      expected = checksum
      expected ||= fetch_checksum(timeout: timeout, url_check: url_check) if verify
      if reused = verified_existing(expected, expected ? Files.open_regular(path) : nil)
        return reused
      end
      Http.download_file(url, path, resume: resume, timeout: timeout, max_redirects: max_redirects,
        progress: progress, max_bytes: max_bytes, deadline: deadline, checksum: expected, url_check: url_check)
    end

    # Like `#download_file`, for the directory descriptor *dir* (not closed):
    # the image is `file_name` in it, and every file operation is relative
    # to *dir*; no path is resolved and the directory is not created.
    def download_file_at(dir : Int32, *, verify : Bool = true, resume : Bool = true,
                         timeout : Time::Span = Http::DEFAULT_TIMEOUT, max_redirects : Int = Http::DEFAULT_REDIRECTS,
                         checksum : Checksum? = nil, progress : Progress? = nil,
                         max_bytes : Int = Http::DEFAULT_MAX_DOWNLOAD, deadline : Time::Span? = nil,
                         url_check : UrlCheck? = nil) : IO::FileDescriptor
      expected = checksum
      expected ||= fetch_checksum(timeout: timeout, url_check: url_check) if verify
      if reused = verified_existing(expected, expected ? Files.open_regular(dir, file_name) : nil)
        return reused
      end
      Http.download_file_at(url, dir, file_name, resume: resume, timeout: timeout, max_redirects: max_redirects,
        progress: progress, max_bytes: max_bytes, deadline: deadline, checksum: expected, url_check: url_check)
    end

    # *existing* rewound when it matches *expected*, else closed and nil.
    private def verified_existing(expected : Checksum?, existing : IO::FileDescriptor?) : IO::FileDescriptor?
      return unless expected && existing
      begin
        if Checksum.of(existing, expected.algorithm) == expected
          existing.rewind
          return existing
        end
      rescue ex
        existing.close
        raise ex
      end
      existing.close
      nil
    end

    # Decompresses the downloaded `.xz` at *source* into *destination*: a
    # file or device path (opened for writing; a regular file is
    # truncated) or any `IO`. No xz or dd process; the data is streamed
    # through libarchive. The block gets the bytes written (the
    # decompressed size is not stored in the xz stream header here, so
    # there is no total). Returns the bytes written.
    #
    # *source* is opened without following a symlink and must be a regular
    # file; a destination path is created with mode 0600 and not followed
    # through a symlink either. `follow_symlinks: true` allows both. With
    # *checksum* the opened source is hashed first and the very same
    # descriptor is then decompressed (`ChecksumMismatchError` before
    # anything is written), which closes the window between verifying and
    # using a file by name.
    def extract(source : String, destination : String | IO, *, sync : Bool = true, checksum : Checksum? = nil,
                follow_symlinks : Bool = false, & : Int64 ->) : Int64
      file = Files.open_regular(source, follow_symlinks) ||
             raise File::Error.new("#{source.inspect} is missing, a symlink or not a regular file", file: source)
      begin
        if checksum
          actual = Checksum.of(file, checksum.algorithm)
          raise ChecksumMismatchError.new(File.basename(source), checksum.hex, actual.hex) unless actual == checksum
          file.rewind
        end
        Image.decompress(file, destination, sync: sync, follow_symlinks: follow_symlinks) { |done| yield done }
      ensure
        file.close
      end
    end

    def extract(source : String, destination : String | IO, *, sync : Bool = true, checksum : Checksum? = nil,
                follow_symlinks : Bool = false) : Int64
      extract(source, destination, sync: sync, checksum: checksum, follow_symlinks: follow_symlinks) { }
    end

    # Decompresses the xz stream *source* into *destination*; see `#extract`.
    def self.decompress(source : IO, destination : String | IO, *, sync : Bool = true,
                        follow_symlinks : Bool = false, & : Int64 ->) : Int64
      case destination
      in String
        file = Files.open_destination(destination, follow_symlinks)
        begin
          written = pump(source, file) { |done| yield done }
          file.flush
          file.fsync if sync
          written
        ensure
          file.close
        end
      in IO
        written = pump(source, destination) { |done| yield done }
        destination.flush
        written
      end
    end

    def self.decompress(source : IO, destination : String | IO, *, sync : Bool = true,
                        follow_symlinks : Bool = false) : Int64
      decompress(source, destination, sync: sync, follow_symlinks: follow_symlinks) { }
    end

    private def self.pump(source : IO, sink : IO, & : Int64 ->) : Int64
      written = 0_i64
      Archive::Reader.decompress(source, filter: "xz") do |reader|
        buffer = Bytes.new(256 * 1024)
        while (count = reader.read(buffer)) > 0
          sink.write(buffer[0, count])
          written += count
          yield written
        end
      end
      written
    end

    def to_s(io : IO) : Nil
      io << file_name
    end
  end
end
