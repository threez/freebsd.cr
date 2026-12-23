require "digest/sha256"
require "digest/sha512"

module FreeBSD::Release
  # Digest algorithms of FreeBSD CHECKSUM files.
  enum Algorithm
    Sha256
    Sha512

    # The name used in CHECKSUM lines and file names (`"SHA256"`).
    def label : String
      to_s.upcase
    end

    # Number of hex digits of a digest.
    def hex_size : Int32
      sha256? ? 64 : 128
    end

    # :nodoc:
    def digest : Digest
      sha256? ? Digest::SHA256.new : Digest::SHA512.new
    end

    def self.from_label?(label : String) : Algorithm?
      case label.upcase
      when "SHA256" then Sha256
      when "SHA512" then Sha512
      end
    end
  end

  # One digest of one file.
  struct Checksum
    BLOCK = 256 * 1024

    getter algorithm : Algorithm
    getter hex : String

    def initialize(@algorithm : Algorithm, hex : String)
      @hex = hex.downcase
    end

    # Hashes everything *io* yields (streamed in 256 KiB blocks);
    # *progress* gets the bytes done.
    def self.of(io : IO, algorithm : Algorithm = Algorithm::Sha256, & : Int64 ->) : Checksum
      digest = algorithm.digest
      buffer = Bytes.new(BLOCK)
      done = 0_i64
      while (count = io.read(buffer)) > 0
        digest.update(buffer[0, count])
        done += count
        yield done
      end
      new(algorithm, digest.final.hexstring)
    end

    def self.of(io : IO, algorithm : Algorithm = Algorithm::Sha256) : Checksum
      of(io, algorithm) { }
    end

    def self.of_file(path : String, algorithm : Algorithm = Algorithm::Sha256, & : Int64 ->) : Checksum
      File.open(path) { |file| of(file, algorithm) { |done| yield done } }
    end

    def self.of_file(path : String, algorithm : Algorithm = Algorithm::Sha256) : Checksum
      of_file(path, algorithm) { }
    end

    # Streams *io* and compares with this checksum.
    def verify(io : IO, & : Int64 ->) : Bool
      Checksum.of(io, algorithm) { |done| yield done } == self
    end

    def verify(io : IO) : Bool
      verify(io) { }
    end

    # Streams the file at *path* and raises `ChecksumMismatchError` when it
    # does not match.
    def verify_file!(path : String, name : String = File.basename(path), & : Int64 ->) : Nil
      actual = Checksum.of_file(path, algorithm) { |done| yield done }
      raise ChecksumMismatchError.new(name, hex, actual.hex) unless actual == self
    end

    def verify_file!(path : String, name : String = File.basename(path)) : Nil
      verify_file!(path, name) { }
    end

    def ==(other : Checksum) : Bool
      algorithm == other.algorithm && hex == other.hex
    end

    def to_s(io : IO) : Nil
      io << algorithm.label << ' ' << hex
    end
  end

  # The parsed content of a FreeBSD `CHECKSUM.SHA256` / `CHECKSUM.SHA512`
  # file: lines of the form `SHA256 (file) = hex` (the GNU form
  # `hex  file` / `hex *file` is accepted too).
  class Checksums
    include Enumerable({String, Checksum})

    # Snapshot images are listed with a build stamp that the published
    # file name lacks: `-BASIC-CLOUDINIT-20261217-49986d608cb5-287428-ufs`.
    STAMP = /-[0-9]{8}-[0-9a-f]+-[0-9]+(?=-(?:ufs|zfs)\.)/

    getter algorithm : Algorithm?

    def initialize(@entries : Hash(String, Checksum) = {} of String => Checksum)
      @algorithm = @entries.each_value.first?.try(&.algorithm)
    end

    # Parses the text; unrecognised lines (blank, comments, PGP armour)
    # are skipped. Raises `ParseError` when no line is a checksum.
    def self.parse(text : String) : Checksums
      entries = {} of String => Checksum
      text.each_line do |line|
        line = line.strip
        next if line.empty?
        if match = line.match(/\A(SHA256|SHA512)\s*\((.+)\)\s*=\s*([0-9a-fA-F]+)\z/)
          algorithm = Algorithm.from_label?(match[1]) || next
          next unless match[3].size == algorithm.hex_size
          entries[match[2]] = Checksum.new(algorithm, match[3])
        elsif match = line.match(/\A([0-9a-fA-F]{64}|[0-9a-fA-F]{128})\s+\*?(\S.*)\z/)
          algorithm = match[1].size == 64 ? Algorithm::Sha256 : Algorithm::Sha512
          entries[match[2]] = Checksum.new(algorithm, match[1])
        end
      end
      raise ParseError.new("no checksum lines found") if entries.empty?
      new(entries)
    end

    # The checksum of *file_name* (exact match, then ignoring a snapshot
    # build stamp in the listed names), nil when absent.
    def []?(file_name : String) : Checksum?
      if exact = @entries[file_name]?
        return exact
      end
      @entries.each do |name, checksum|
        return checksum if name.sub(STAMP, "") == file_name
      end
      nil
    end

    def [](file_name : String) : Checksum
      self[file_name]? || raise ChecksumNotFoundError.new("no checksum for #{file_name}")
    end

    def file_names : Array(String)
      @entries.keys
    end

    def size : Int32
      @entries.size
    end

    def each(& : {String, Checksum} ->) : Nil
      @entries.each { |name, checksum| yield({name, checksum}) }
    end
  end
end
