# Entry point for FreeBSD release images (the VM-IMAGES on
# download.freebsd.org): name and URL building, download with redirects,
# resume, progress and timeouts, checksum parsing and streamed
# verification, and decompression of the `.xz` straight into a file or
# device.
#
# Provides:
# - `FreeBSD::Release::Image` — version, arch, flavor, fs and format to URL and file name
# - `FreeBSD::Release::Checksums` / `Checksum` — BSD-style CHECKSUM files, streamed verification
# - `FreeBSD::Release::Http` — redirect-following GET with resume and progress
# - `FreeBSD::Release::Image#download` / `#extract` — fetch, verify, unpack
#
# ```
# require "freebsd/release"
#
# image = FreeBSD::Release::Image.release("15.2", flavor: FreeBSD::Release::Flavor::CloudInit)
# image.file_name # => "FreeBSD-15.2-RELEASE-amd64-BASIC-CLOUDINIT-ufs.raw.xz"
# path = image.download("/var/cache/images") { |done, total| print "\r#{done}/#{total}" }
# image.extract(path, "/dev/zvol/zroot/vm0")
# ```
#
# **Authenticity:** the CHECKSUM files in VM-IMAGES are not signed (unlike
# the CHECKSUM.SHA256 of installer images, which have signed manifests).
# TLS to download.freebsd.org is the only authenticity check; verification
# protects against corruption, not against a compromised mirror or CDN.
#
# **Safety:** a redirect from `https` to `http` is refused; bodies are
# capped (`max_bytes:`); the `.part` file is created exclusively (0600,
# never through a symlink) and the finished file is verified and unpacked
# through one descriptor (`Image#download_file`, `Image#extract(checksum:)`).
# An `http://` mirror gives no authenticity at all.
#
# Decompression needs libarchive (`freebsd/archive`).
module FreeBSD::Release
  # True when running on FreeBSD (decompression uses its libarchive).
  SUPPORTED = {{ flag?(:freebsd) }}
end

require "../freebsd/archive"
require "./release/errors"
require "./release/checksum"
require "./release/files"
require "./release/http"
require "./release/image"
