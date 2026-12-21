require "../spec_helper"
require "../../src/freebsd/unbound"
require "file_utils"

UNBOUND_ROOT = {{ flag?(:freebsd) }} && LibC.getuid == 0

# A stand-in for the unbound control socket: records each request and
# answers from the handler (command line and data lines in, reply out).
class FakeUnbound
  getter path : String
  @dir : String
  @server : UNIXServer
  getter requests = [] of {String, Array(String)}

  def initialize(@handler : Proc(String, Array(String), String))
    @dir = File.tempname("crunbound")
    Dir.mkdir_p(@dir)
    @path = File.join(@dir, "ctl")
    @server = UNIXServer.new(@path)
    spawn serve
  end

  private def serve
    while client = @server.accept?
      handle(client)
    end
  end

  private def handle(client : UNIXSocket)
    line = client.gets.to_s.chomp
    data = [] of String
    if line.matches?(/\AUBCT1 (local_datas|local_datas_remove|local_zones|local_zones_remove)\z/)
      while item = client.gets(chomp: false)
        break if item == "\u0004\n"
        data << item.chomp
      end
    end
    @requests << {line, data}
    client << @handler.call(line, data)
    client.flush
  ensure
    client.try(&.close)
  end

  # For a forked child: it inherits the listening socket and this server's
  # accept fiber, so both processes could answer connections, from two
  # different handler states. This closes the child's descriptor with a plain
  # close(2) (`UNIXServer#close` would shutdown(2) the socket the parent
  # still serves on); the parent keeps answering and the socket file stays.
  def release_in_child : Nil
    LibC.close(@server.fd)
  end

  def close
    @server.close
    FileUtils.rm_rf(@dir)
  end
end

def with_fake_unbound(handler : Proc(String, Array(String), String) = ->(_c : String, _d : Array(String)) { "ok\n" }, &)
  fake = FakeUnbound.new(handler)
  begin
    yield fake
  ensure
    fake.close
  end
end
