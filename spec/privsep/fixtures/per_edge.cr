# Fixture for spec/privsep/per_edge_spec.cr: a per-edge handler factory in a
# graph. Two clients (main and `other`) talk to the process `db`; each gets
# its own handler, built from its edge.
#
#   main  --talks_to--> db (serves with ->(edge) { ... })
#   main  --talks_to--> other --talks_to--> db
require "../../../src/freebsd/sandbox"

FreeBSD::Privsep.service PerEdgeFixtureDb do
  rpc whoami, returns: String
  rpc bump, returns: Int64
end

FreeBSD::Privsep.service PerEdgeFixtureOther do
  rpc poke, returns: Int64
end

class PerEdgeFixtureDbHandler < PerEdgeFixtureDb::Handler
  def initialize(@edge : FreeBSD::Privsep::Edge)
    @count = 0_i64
  end

  def whoami : String
    creds = @edge.credentials
    "peer=#{@edge.peer} local=#{@edge.local} creds=#{creds ? "yes" : "no"}"
  end

  def bump : Int64
    @count += 1
  end
end

class PerEdgeFixtureOtherHandler < PerEdgeFixtureOther::Handler
  def poke : Int64
    FreeBSD::Sandbox.db.bump
  end
end

FreeBSD::Sandbox.define do
  talks_to :db, :other

  process :db do
    serves PerEdgeFixtureDb, with: ->(edge : FreeBSD::Privsep::Edge) { PerEdgeFixtureDbHandler.new(edge) }
  end

  process :other do
    talks_to :db
    serves PerEdgeFixtureOther, with: PerEdgeFixtureOtherHandler
  end
end

PerEdgeFixtureDb::Client
PerEdgeFixtureOther::Client
puts "main whoami: #{FreeBSD::Sandbox.db.whoami}"
puts "main bump: #{FreeBSD::Sandbox.db.bump} #{FreeBSD::Sandbox.db.bump}"
puts "other poke: #{FreeBSD::Sandbox.other.poke}"
puts "main bump: #{FreeBSD::Sandbox.db.bump}"
