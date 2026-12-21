require "../spec_helper"
require "../../src/freebsd/casper/helper"

describe "helper process title" do
  {% if flag?(:freebsd) %}
    it "reads `<progname>: <name>` like libcasper, without a leading blank" do
      client, pd = FreeBSD::Casper::Helper.spawn_early("titled") { |_server| sleep 30.seconds }
      begin
        sleep 300.milliseconds
        title = `ps -o command= -p #{pd.current_pid}`.chomp
        title.should start_with("#{File.basename(Process.executable_path.not_nil!)}: titled")
      ensure
        pd.kill(Signal::KILL)
        pd.close
        client.close
      end
    end
  {% end %}
end
