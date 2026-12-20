require "spec"
require "file_utils"
require "../../src/freebsd/atomic_file"

describe FreeBSD::AtomicFile do
  it "writes once and reports changes" do
    dir = File.join(Dir.tempdir, "atomic-#{Random::Secure.hex(4)}")
    Dir.mkdir_p(dir)
    path = File.join(dir, "f")
    begin
      FreeBSD::AtomicFile.write_if_changed(path, "a\n").should be_true
      File.info(path).permissions.should eq File::Permissions.new(0o644)
      mtime = File.info(path).modification_time
      FreeBSD::AtomicFile.write_if_changed(path, "a\n").should be_false
      File.info(path).modification_time.should eq mtime
      File.chmod(path, 0o600)
      FreeBSD::AtomicFile.write_if_changed(path, "b\n").should be_true
      File.read(path).should eq "b\n"
      File.info(path).permissions.should eq File::Permissions.new(0o600)
      Dir.children(dir).should eq ["f"]
    ensure
      FileUtils.rm_rf(dir)
    end
  end
end
