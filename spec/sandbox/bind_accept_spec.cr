require "../spec_helper"

describe "Sandbox.define bind" do
  it_on_capsicum "serves an accepted connection in capability mode with the default rights" do
    bin = File.tempname("bind_accept", "")
    begin
      build = Process.run(CRYSTAL_BIN, ["build", File.join(__DIR__, "fixtures", "bind_accept.cr"), "-o", bin] + CRYSTAL_BUILD_FLAGS,
        output: Process::Redirect::Inherit, error: Process::Redirect::Inherit)
      build.success?.should be_true
      process = Process.new(bin, output: Process::Redirect::Pipe, error: Process::Redirect::Inherit)
      begin
        port = process.output.gets.not_nil!.to_i
        TCPSocket.open("127.0.0.1", port) do |socket|
          socket.read_timeout = 5.seconds
          socket.puts "hello"
          socket.gets.should eq("echo:hello")
        end
        process.wait.success?.should be_true
      ensure
        process.terminate rescue nil
      end
    ensure
      File.delete(bin) if File.exists?(bin)
    end
  end
end
