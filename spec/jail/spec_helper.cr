require "../spec_helper"
require "../../src/freebsd/jail/all"

JAIL_ROOT = {{ flag?(:freebsd) }} && LibC.getuid == 0

# A jail name unique to this spec run.
def test_jail_name(tag : String) : String
  "crspec_#{tag}_#{Process.pid}_#{Random.rand(1_000_000)}"
end

# Create a persistent jail rooted at "/" and always remove it afterwards.
def with_test_jail(tag : String, extra = {} of String => String, &)
  params = {"name" => test_jail_name(tag), "path" => "/"} of String => FreeBSD::Jail::Value
  extra.each { |key, value| params[key] = value }
  handle = FreeBSD::Jail.create(params)
  begin
    yield handle
  ensure
    begin
      handle.remove
    rescue FreeBSD::Jail::NotFoundError
    end
  end
end
