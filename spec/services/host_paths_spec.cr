require "../spec_helper"
require "../../src/freebsd/services/host"
require "../../src/freebsd/capsicum"
require "../../src/freebsd/privsep"

private alias PH = FreeBSD::Services::Host

private def ph_client(server : PH::Server) : PH::Api::Client
  a, b = UNIXSocket.pair(Socket::Type::SEQPACKET)
  limits = FreeBSD::Privsep::Limits.new(error_rate: 10_000, error_budget: 100_000)
  FreeBSD::Privsep::Edge.new(b, peer: "client", local: "host", dispatcher: server, limits: limits).start
  PH::Api::Client.new(FreeBSD::Privsep::Edge.new(a, peer: "host", local: "client", limits: limits).start)
end

describe "FreeBSD::Services::Host paths" do
  it_on_capsicum "answers odd pids as it does any other: denied unless listed, and not found when listed but absent" do
    unlisted = ph_client(PH::Server.new(pids: [Process.pid]))
    [-1, 0, Int32::MIN, Int32::MAX, 99_999_999].each do |pid|
      expect_raises(PH::Api::Denied) { unlisted.process_usage(pid) }
    end
    # listed, but not a process: the same answer as for any absent pid
    listed = ph_client(PH::Server.new(pids: [-1, Int32::MAX, 99_999_999]))
    [-1, Int32::MAX, 99_999_999].each do |pid|
      expect_raises(PH::Api::NoSuchProcess) { listed.process_usage(pid) }.pid.should eq(pid)
    end
    # nothing listed at all: denied before any lookup
    expect_raises(PH::Api::Denied) { ph_client(PH::Server.new).process_usage(Process.pid.to_i32) }
  end
end
