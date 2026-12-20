require "../spec_helper"
require "../../src/freebsd/release"
require "http/server"
require "file_utils"

# Runs an HTTP server on an ephemeral loopback port while the block runs;
# yields the base URL.
def with_http_server(handler : HTTP::Handler | Proc(HTTP::Server::Context, Nil), &)
  server = HTTP::Server.new(handler)
  address = server.bind_tcp("127.0.0.1", 0)
  spawn { server.listen }
  Fiber.yield
  begin
    yield "http://127.0.0.1:#{address.port}"
  ensure
    server.close
  end
end

# A scratch directory removed after the block.
def with_tmpdir(&)
  dir = File.join(Dir.tempdir, "release-spec-#{Process.pid}-#{Random.rand(1_000_000)}")
  Dir.mkdir_p(dir)
  begin
    yield dir
  ensure
    FileUtils.rm_rf(dir)
  end
end
