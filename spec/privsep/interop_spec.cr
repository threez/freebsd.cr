require "./spec_helper"
require "file_utils"

# Interoperability with plain libnv: small C programs (spec/privsep/fixtures)
# that use nvlist_send/nvlist_recv only talk to a Crystal service, and a
# Crystal client talks to a C service.

FreeBSD::Privsep.service InteropApi do
  rpc upcase(s : String), returns: String
  rpc write_to(sink : IO::FileDescriptor, text : String)
  rpc pipe_text, returns: IO::FileDescriptor, rights: [:read]
  rpc boom
end

class InteropHandler < InteropApi::Handler
  def upcase(s : String) : String
    s.upcase
  end

  def write_to(sink : IO::FileDescriptor, text : String) : Nil
    sink.puts text
    sink.flush
  end

  def pipe_text : IO::FileDescriptor
    r, w = IO.pipe
    w.print "from Crystal"
    w.close
    r
  end

  def boom : Nil
    raise "kaboom"
  end
end

private def compile_c(dir : String, name : String) : String?
  cc = Process.find_executable("cc") || return
  binary = File.join(dir, name)
  status = Process.run(cc, ["-o", binary, File.join(__DIR__, "fixtures", "#{name}.c"), "-lnv"],
    output: Process::Redirect::Inherit, error: Process::Redirect::Inherit)
  raise "cc failed for #{name}" unless status.success?
  binary
end

describe "libnv interoperability" do
  it_on_capsicum "serves a plain libnv client (nvlist_send/nvlist_recv, descriptors included)" do
    dir = File.join(Dir.tempdir, "privsep-interop-#{Random::Secure.hex(6)}")
    Dir.mkdir(dir, 0o700)
    File.chmod(dir, 0o700)
    begin
      client_bin = compile_c(dir, "interop_client")
      next unless client_bin
      path = File.join(dir, "svc.sock")
      log = IO::Memory.new
      daemon = FreeBSD::Privsep::Daemon.new(InteropApi, -> { InteropHandler.new }, socket: path,
        allow_uids: [LibC.getuid.to_i], log: log).start
      begin
        output = IO::Memory.new
        error = IO::Memory.new
        status = Process.run(client_bin, [path], output: output, error: error)
        status.success?.should be_true, error.to_s
        text = output.to_s
        text.should contain("server=daemon kind=hello api=#{InteropApi::API_ID}")
        text.should contain("upcase kind=reply id=1 value=HELLO")
        text.should contain("write_to kind=reply")
        text.should contain("piped=via descriptor")
        text.should contain("boom kind=error message=internal error")
        text.should contain("nope=closed")
        log.to_s.should contain("unknown op")
        daemon.clients.should eq(0)
      ensure
        daemon.stop
      end
    ensure
      FileUtils.rm_rf(dir)
    end
  end

  it_on_capsicum "calls a plain libnv service" do
    dir = File.join(Dir.tempdir, "privsep-interop-#{Random::Secure.hex(6)}")
    Dir.mkdir(dir, 0o700)
    File.chmod(dir, 0o700)
    begin
      server_bin = compile_c(dir, "interop_server")
      next unless server_bin
      path = File.join(dir, "c.sock")
      process = Process.new(server_bin, [path, InteropApi::API_ID.to_s], error: Process::Redirect::Inherit)
      begin
        50.times do
          break if File.exists?(path)
          sleep 100.milliseconds
        end
        File.exists?(path).should be_true
        with_trap_capture do |traps|
          client = InteropApi::Client.connect(path)
          client.upcase("from crystal").should eq("FROM CRYSTAL")
          fd = client.pipe_text
          fd.gets_to_end.should eq("from C")
          fd.close
          traps.none?.should be_true
          client.close
        end
      ensure
        process.terminate rescue nil
        process.wait
      end
    ensure
      FileUtils.rm_rf(dir)
    end
  end
end
