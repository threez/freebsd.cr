require "../spec_helper"
require "file_utils"
require "../../src/freebsd/devd"
require "../../src/freebsd/devd/rctl"

DEVD_ROOT = {{ flag?(:freebsd) }} && LibC.getuid == 0

# A stand-in for devd: a socket of `type` at a temporary path whose
# accepted client receives `messages` (one write each).
def with_fake_devd(type : Socket::Type, messages : Array(String), & : String ->)
  dir = File.tempname("crdevd")
  Dir.mkdir(dir)
  path = File.join(dir, "devd.pipe")
  server = UNIXServer.new(path, type)
  done = Channel(Nil).new
  spawn do
    if client = server.accept?
      begin
        messages.each { |message| client.write(message.to_slice); client.flush }
      rescue IO::Error
        # the client hung up (it refused the input)
      end
      done.receive?
      client.close
    end
  end
  begin
    yield path
  ensure
    done.close
    server.close
    FileUtils.rm_rf(dir)
  end
end
