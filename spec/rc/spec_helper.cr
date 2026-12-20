require "../spec_helper"
require "file_utils"
require "../../src/freebsd/rc"

RC_ROOT = {{ flag?(:freebsd) }} && LibC.getuid == 0

# Runs the block with a fresh temporary directory standing in for a root.
def with_rc_root(&)
  dir = File.tempname("crrc")
  Dir.mkdir_p(dir)
  begin
    yield dir
  ensure
    FileUtils.rm_rf(dir)
  end
end

def put(root : String, path : String, content : String) : String
  full = File.join(root, path)
  Dir.mkdir_p(File.dirname(full))
  File.write(full, content)
  full
end
