# Fixture for spec/services/archive_launch_spec.cr: the archive service as a
# `Sandbox.define` process (Capsicum capability mode), driven by main.
#
#   main --talks_to--> archive (sandboxed, handler built by a factory)
require "../../../src/freebsd/sandbox"
require "../../../src/freebsd/services/archive"

alias LaunchArchive = FreeBSD::Services::Archive

# Reports whether the process really is in capability mode: the probe path
# writes the answer into the output descriptor.
class ArchiveLaunchServer < LaunchArchive::Server
  def read_entry(input : IO::FileDescriptor, path : String, output : IO::FileDescriptor, max_bytes : UInt64) : UInt64
    return super unless path == "__probe__"
    opened = begin
      File.open("/etc/passwd") { true }
    rescue File::Error
      false
    end
    text = "capmode=#{FreeBSD::Capsicum.sandboxed?} path_open=#{opened}"
    output.print(text)
    output.flush
    text.bytesize.to_u64
  end
end

FreeBSD::Sandbox.define do
  sandbox false # main is the test driver: it makes scratch files
  talks_to :archive

  process :archive do
    serves LaunchArchive::Api, with: -> {
      ArchiveLaunchServer.new(filters: ["xz", "gzip"], max_entries: 100,
        max_entry_bytes: 1_u64 << 20, max_total_bytes: 8_u64 << 20)
    }
  end
end

def scratch(bytes : Bytes? = nil) : File
  file = File.tempfile("archive-launch")
  file.delete
  if bytes
    file.write(bytes)
    file.flush
    file.rewind
  end
  file
end

io = IO::Memory.new
FreeBSD::Archive::Writer.open(io, FreeBSD::Archive::Format::Tar, compression: FreeBSD::Archive::Compression::Xz) do |tar|
  tar.add_directory("dir", mode: 0o750)
  tar.add_file("dir/a.txt", "alpha\n", mode: 0o640)
  tar.add_file("b.txt", "bravo bravo\n")
end

client = FreeBSD::Sandbox.archive
input = scratch(io.to_slice)
names = [] of String
LaunchArchive.each_entry(client, input) { |entry| names << entry.path.chomp('/') }
puts "entries: #{names.sort.join(",")}"

output = scratch
input.rewind
written = client.read_entry(input, "dir/a.txt", output, UInt64::MAX)
output.rewind
puts "read: #{written} #{output.gets_to_end.inspect}"

output = scratch
input.rewind
client.read_entry(input, "__probe__", output, UInt64::MAX)
output.rewind
puts "probe: #{output.gets_to_end}"

begin
  client.decompress(input, scratch, "zstd", UInt64::MAX)
  puts "denied: no"
rescue ex : LaunchArchive::Api::FilterDenied
  puts "denied: #{ex.filter}"
end

begin
  client.list(scratch(Bytes.new(4096) { |i| ((i * 7919) % 256).to_u8 }), 0_u32, 10_u32)
  puts "garbage: no"
rescue LaunchArchive::Api::BadArchive
  puts "garbage: BadArchive"
end
