# Fixture for spec/privsep/privileged_spec.cr: a graph with a process that
# does not enter capability mode (`sandbox false`) next to a sandboxed one,
# and handlers built by a factory proc and by `args:`.
#
#   main --talks_to--> worker (sandbox false, handler from a proc)
#   main --talks_to--> boxed  (sandboxed, handler from `args:`)
require "../../../src/freebsd/sandbox"

FreeBSD::Privsep.service PrivFixtureApi do
  rpc status, returns: String
  rpc can_open_path, returns: Bool
end

class PrivFixtureHandler < PrivFixtureApi::Handler
  def initialize(@tag : String)
  end

  def status : String
    "tag=#{@tag} capmode=#{FreeBSD::Capsicum.sandboxed?} traced_off=#{FreeBSD::Privsep.trace_disabled?}"
  end

  def can_open_path : Bool
    File.exists?(ENV["FIXTURE_PATH"])
  end
end

FreeBSD::Sandbox.define do
  talks_to :worker, :boxed

  process :worker do
    sandbox false
    open("token", File, rights: false) { File.open(ENV["FIXTURE_PATH"]) }
    serves PrivFixtureApi, with: -> { PrivFixtureHandler.new("proc:#{FreeBSD::Sandbox::Processes::Worker.token.gets_to_end.strip}") }
  end

  process :boxed do
    serves PrivFixtureApi, with: PrivFixtureHandler, args: {tag: "args"}
  end
end

PrivFixtureApi::Client # both peers are typed clients; main asks each for its view
puts "worker: #{FreeBSD::Sandbox.worker.status}"
puts "worker-path: #{FreeBSD::Sandbox.worker.can_open_path}"
puts "boxed: #{FreeBSD::Sandbox.boxed.status}"
puts "boxed-path: #{FreeBSD::Sandbox.boxed.can_open_path}"
