# Fixture for spec/services/release_launch_spec.cr: the release service as a
# `Sandbox.define` process without capability mode (`sandbox false`; it needs
# the network and keeps the uid of the caller: no root needed), driven by main.
#
# Environment: MIRROR (https base URL of the test mirror), DEST (the directory
# to download into), SSL_CERT_FILE (trusts the mirror's certificate).
require "../../../src/freebsd/sandbox"
require "../../../src/freebsd/services/release"

alias LaunchRelease = FreeBSD::Services::Release

FreeBSD::Sandbox.define do
  sandbox false # main drives the test and opens DEST
  talks_to :release

  process :release do
    sandbox false # the downloader needs DNS and the network
    serves LaunchRelease::Api, with: -> {
      LaunchRelease::Server.new(mirrors: [ENV["MIRROR"]], versions: /15\.\d+/, branches: ["RELEASE"],
        max_bytes: 10_i64 << 20)
    }
  end
end

client = FreeBSD::Sandbox.release
done = [] of UInt64
client.on_progress { |bytes, _total| done << bytes }

spec = LaunchRelease::ImageSpec.release("15.2")
puts "url: #{client.image_url(spec).sub(ENV["MIRROR"], "MIRROR")}"

directory = File.open(ENV["DEST"])
result = client.fetch(spec, directory, true)
puts "fetched: #{result.file_name} #{result.size} #{result.sha256}"
puts "verified: #{client.verify(directory, result.file_name, result.sha256).size}"
sleep 50.milliseconds
puts "progress: #{done.last? || 0}"

begin
  client.image_url(LaunchRelease::ImageSpec.release("16.0"))
  puts "denied: no"
rescue ex : LaunchRelease::Api::Denied
  puts "denied: #{ex.what}"
end

begin
  client.verify(directory, result.file_name, "0" * 64)
  puts "mismatch: no"
rescue ex : LaunchRelease::Api::ChecksumMismatch
  puts "mismatch: #{ex.file_name}"
end
