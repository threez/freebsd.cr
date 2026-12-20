require "../spec_helper"
require "../../src/freebsd/cloud_init"
require "file_utils"

CLOUD_INIT_ROOT = {{ flag?(:freebsd) }} && LibC.getuid == 0

# A scratch directory removed after the block.
def with_tmpdir(&)
  dir = File.join(Dir.tempdir, "cloud-init-spec-#{Process.pid}-#{Random.rand(1_000_000)}")
  Dir.mkdir_p(dir)
  begin
    yield dir
  ensure
    FileUtils.rm_rf(dir)
  end
end
