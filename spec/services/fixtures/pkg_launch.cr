# Fixture for spec/services/pkg/launch_spec.cr: starts the package service for
# real as a `Sandbox.define` process (`sandbox false`, as it runs under rc).
# The backend is a fake (a set of names), so the fixture needs neither root nor
# a pkg database; it prints one `key: value` line per check.
require "../../../src/freebsd/sandbox"
require "../../../src/freebsd/services/pkg"

alias PkgLaunch = FreeBSD::Services::Pkg

class PkgLaunchBackend < PkgLaunch::Backend
  def initialize
    @have = Set{"pkg"}
  end

  def enabled_repositories : Array(String)
    ["FreeBSD"]
  end

  def installed(names : Array(String)) : Array(String)
    names.select { |name| @have.includes?(name) }
  end

  def ensure(names : Array(String), update : Bool, &on_progress : PkgLaunch::Progress ->) : Array(String)
    missing = names.reject { |name| @have.includes?(name) }
    missing.each do |name|
      on_progress.call(PkgLaunch::Progress.new("install_begin", name, 0_i64, 0_i64))
      @have << name
    end
    missing
  end

  def update_catalog(&_on_progress : PkgLaunch::Progress ->) : Nil
  end
end

FreeBSD::Sandbox.define do
  talks_to :pkg

  process :pkg do
    sandbox false # pkg runs scripts, writes /var/db/pkg and fetches
    serves PkgLaunch::Api, with: -> {
      policy = PkgLaunch::Policy.new(names: ["curl", "git"], repositories: ["FreeBSD"], max_packages: 2,
        operations: [PkgLaunch::Policy::Op::Ensure, PkgLaunch::Policy::Op::Installed])
      server = PkgLaunch::Server.new(policy, PkgLaunchBackend.new)
      server.enter_target! # no target configured: nothing to enter
      server
    }
  end
end

pkg = FreeBSD::Sandbox.pkg
steps = [] of String
pkg.on_progress { |kind, package, _current, _total| steps << "#{kind}:#{package}" }
puts "ensure: #{pkg.ensure_installed(["curl", "git"]).join(",")}"
puts "again: #{pkg.ensure_installed(["curl"]).size}"
puts "installed: #{pkg.installed(["curl", "git"]).join(",")}"
begin
  pkg.ensure_installed(["rootkit"])
  puts "name: allowed"
rescue ex : PkgLaunch::Api::Denied
  puts "name: denied #{ex.reason}"
end
begin
  pkg.update_catalog
  puts "catalog: allowed"
rescue ex : PkgLaunch::Api::Denied
  puts "catalog: denied #{ex.reason}"
end
begin
  pkg.ensure_installed(["curl", "git", "curl2"])
rescue ex : PkgLaunch::Api::LimitExceeded
  puts "limit: #{ex.limit}"
end
sleep 100.milliseconds # events are asynchronous
puts "progress: #{steps.join(",")}"
STDOUT.flush
