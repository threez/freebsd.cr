require "../../privsep"
require "../../nvlist"
require "../../release"

module FreeBSD::Services
  # The image downloader and verifier as a service. It needs the network,
  # so it is not in capability mode, but it holds nothing else: it runs
  # unprivileged, may only talk to the mirrors it was configured with
  # (`https`), and writes only into the directory descriptor the client
  # gives it (never a path the client names).
  module Release
    # Which image: the strings are the names of
    # `::FreeBSD::Release::Image` (`arch`: `amd64`, `aarch64`, `riscv64`;
    # `flavor`: `plain` or `cloudinit`; `fs`: `ufs` or `zfs`; `format`:
    # `raw`, `qcow2`, `vhd`, `vmdk`; `branch`: `RELEASE`, `BETA1`, ...).
    # An empty `mirror` selects the handler's first (default) mirror;
    # otherwise it must be one of the handler's mirrors.
    record ImageSpec, version : String, branch : String, arch : String, flavor : String, fs : String,
      format : String, mirror : String do
      include ::FreeBSD::NVList::Serializable

      def self.release(version : String, *, arch : String = "amd64", flavor : String = "plain", fs : String = "ufs",
                       format : String = "raw", mirror : String = "") : ImageSpec
        new(version, "RELEASE", arch, flavor, fs, format, mirror)
      end
    end

    # What `fetch` and `verify` report about the image file: its name in
    # the directory, its size, and the SHA-256 (hex) of the content that
    # was verified.
    record FetchResult, file_name : String, size : UInt64, sha256 : String do
      include ::FreeBSD::NVList::Serializable
    end
  end
end

# The commands of the release service. `dest` and `dir` are directory
# descriptors (`File.open(directory)`): the image is created, resumed,
# verified and renamed into place *in that directory*, with `openat(2)`
# and friends relative to the descriptor. The service never opens a path.
FreeBSD::Privsep.service FreeBSD::Services::Release::Api do
  # The URL the image would be downloaded from (nothing is fetched), after
  # the handler checked the spec against its allow-lists.
  rpc image_url(spec : FreeBSD::Services::Release::ImageSpec), returns: String
  # Downloads the image into `dest`, verifying it against the mirror's
  # CHECKSUM.SHA256 when `verify` is true (see the module documentation
  # about unsigned CHECKSUM files), and reports `progress` events meanwhile.
  # A verified file that is there already is reused; a `.part` file is
  # resumed.
  rpc fetch(spec : FreeBSD::Services::Release::ImageSpec, dest : IO::FileDescriptor, verify : Bool), returns: FreeBSD::Services::Release::FetchResult, timeout: 2.hours
  # Hashes `file_name` (a published image name) in `dir` and compares with
  # `sha256` (hex).
  rpc verify(dir : IO::FileDescriptor, file_name : String, sha256 : String), returns: FreeBSD::Services::Release::FetchResult, timeout: 30.minutes

  # Bytes downloaded so far, and the total (0 when the server did not say).
  event progress(done : UInt64, total : UInt64)

  # The request is outside the handler's allow-lists: `what` is `"version"`,
  # `"branch"`, `"arch"`, `"flavor"`, `"fs"`, `"format"`, `"mirror"`,
  # `"host"` (a redirect left the mirror), `"file_name"`, `"sha256"` or
  # `"max_bytes"` (the handler has no size limit configured).
  error Denied, what : String
  # The download failed; `status` is the HTTP status, 0 when there was no
  # response (connection, TLS, timeout, size limit, ...).
  error DownloadFailed, status : Int32
  # The content does not match its checksum.
  error ChecksumMismatch, file_name : String
  # `dest`/`dir` is not a directory.
  error BadDestination
  # `file_name` is not in `dir`.
  error NotFound, file_name : String
end
