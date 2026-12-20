require "../spec_helper"
require "../../src/freebsd/kenv"

KENV_ROOT = {{ flag?(:freebsd) }} && LibC.getuid == 0

# `kenv(1)` output as a hash: lines of `name="value"`.
def kenv_cmd : Hash(String, String)
  output = IO::Memory.new
  status = Process.run("/bin/kenv", output: output, error: Process::Redirect::Close)
  raise "kenv failed" unless status.success?
  output.to_s.lines.each_with_object({} of String => String) do |line, result|
    if match = line.match(/\A([^=]+)="(.*)"\z/)
      result[match[1]] = match[2]
    end
  end
end
