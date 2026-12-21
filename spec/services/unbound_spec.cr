require "../unbound/spec_helper"
require "../../src/freebsd/services/unbound"
require "../../src/freebsd/capsicum"
require "../../src/freebsd/privsep"

private alias SU = FreeBSD::Services::Unbound
private alias UB = FreeBSD::Unbound

# An in-memory stand-in for unbound's control commands.
private class MemoryUnbound
  getter zones = {} of String => String
  getter data = [] of String
  getter reloads = 0

  def handler : Proc(String, Array(String), String)
    ->(line : String, _data : Array(String)) { answer(line) }
  end

  private def answer(line : String) : String # ameba:disable Metrics/CyclomaticComplexity
    parts = line.split(' ', 3)
    command = parts[1]? || ""
    rest = parts[2]? || ""
    case command
    when "status"
      "version: 1.2.3\nuptime: 5 seconds\nunbound (pid 77) is running...\n"
    when "local_data"
      @data << rest unless @data.includes?(rest)
      "ok\n"
    when "local_data_remove"
      @data.reject! { |entry| owner = entry.split(' ', 2).first; owner == rest || owner.ends_with?(".#{rest}") }
      "ok\n"
    when "local_zone"
      name, _, type = rest.partition(' ')
      @zones[name] = type
      "ok\n"
    when "local_zone_remove"
      @zones.delete(rest)
      "ok\n"
    when "list_local_data"
      @data.map { |entry| "#{entry}\n" }.join
    when "list_local_zones"
      @zones.map { |name, type| "#{name} #{type}\n" }.join
    when "reload"
      @reloads += 1
      "ok\n"
    else
      "error unknown command #{command}\n"
    end
  end
end

private def temp_dir : String
  dir = File.tempname("svc-unbound")
  Dir.mkdir_p(dir)
  dir
end

private def open_dir_io(path : String) : IO::FileDescriptor
  IO::FileDescriptor.new(handle: FreeBSD::SafeFS.open_dir(path), blocking: true)
end

# Denied calls are errors; the default error rate would trap the edge.
private def spec_limits
  FreeBSD::Privsep::Limits.new(error_rate: 1000, error_budget: 100_000)
end

private def unbound_client(server : SU::Server) : SU::Api::Client
  a, b = UNIXSocket.pair(Socket::Type::SEQPACKET)
  FreeBSD::Privsep::Edge.new(b, peer: "client", local: "unbound", dispatcher: server, limits: spec_limits).start
  SU::Api::Client.new(FreeBSD::Privsep::Edge.new(a, peer: "unbound", local: "client", limits: spec_limits).start)
end

private def rec(name : String, type : String, rdata : String, ttl : UInt32 = 300_u32) : SU::RecordData
  SU::RecordData.new(name, ttl, type, rdata)
end

private def configured(control, max_ttl : Int32 = 86_400, max_records : Int32 = 1000,
                       persist_dir : IO::FileDescriptor? = nil, status : Bool = false, reload : Bool = false,
                       zone_types : Array(UB::ZoneType) = [UB::ZoneType::Static])
  SU::Server.new(control, zones: ["lab.example"], record_types: ["A", "TXT", "MX"], zone_types: zone_types,
    max_ttl: max_ttl, max_records: max_records, persist_dir: persist_dir, status: status, reload: reload)
end

describe "FreeBSD::Services::Unbound" do
  it_on_capsicum "denies everything by default and changes nothing" do
    memory = MemoryUnbound.new
    with_fake_unbound(memory.handler) do |fake|
      client = unbound_client(SU::Server.new(UB::Control.new(fake.path)))
      expect_raises(SU::Api::Denied) { client.status }
      expect_raises(SU::Api::Denied) { client.local_data(rec("web.lab.example", "A", "10.0.0.5")) }
      expect_raises(SU::Api::Denied) { client.local_data_remove("web.lab.example") }
      expect_raises(SU::Api::Denied) { client.local_zone("lab.example", "static") }
      expect_raises(SU::Api::Denied) { client.local_zone_remove("lab.example") }
      expect_raises(SU::Api::Denied) { client.list_local_data }
      expect_raises(SU::Api::Denied) { client.reload }
      expect_raises(SU::Api::Denied) { client.persist("lab.example") }
      expect_raises(SU::Api::Denied) { client.unpersist("lab.example") }
      fake.requests.should be_empty
    end
  end

  it_on_capsicum "adds, lists and removes data below an allowed suffix" do
    memory = MemoryUnbound.new
    with_fake_unbound(memory.handler) do |fake|
      client = unbound_client(configured(UB::Control.new(fake.path), status: true, reload: true))
      client.status.running?.should be_true
      client.status.pid.should eq(77)
      client.status.version.should eq("1.2.3")
      client.status.fields.keys.should contain("uptime")
      client.local_zone("lab.example", "static")
      client.local_data(rec("Web.Lab.Example", "A", "10.0.0.5"))
      client.local_data(rec("lab.example", "MX", "10 mail.lab.example"))
      client.local_data(rec("t.lab.example", "TXT", %(it's "x")))
      memory.zones.should eq({"lab.example." => "static"})
      memory.data.should contain("web.lab.example. 300 IN A 10.0.0.5")
      listed = client.list_local_data
      listed.map(&.type).sort!.should eq(["A", "MX", "TXT"])
      listed.find!(&.type.==("A")).rdata.should eq("10.0.0.5")
      client.local_data_remove("web.lab.example")
      client.list_local_data.map(&.type).sort!.should eq(["MX", "TXT"])
      client.reload
      memory.reloads.should eq(1)
      client.local_zone_remove("lab.example")
      memory.zones.should be_empty
    end
  end

  it_on_capsicum "refuses names, types and TTLs outside the allow-lists without calling unbound" do
    memory = MemoryUnbound.new
    with_fake_unbound(memory.handler) do |fake|
      client = unbound_client(configured(UB::Control.new(fake.path), max_ttl: 600))
      expect_raises(SU::Api::Denied) { client.local_data(rec("web.other.example", "A", "10.0.0.5")) }
      expect_raises(SU::Api::Denied) { client.local_data(rec("notlab.example", "A", "10.0.0.5")) }
      expect_raises(SU::Api::Denied) { client.local_data(rec("lab.example.evil.com", "A", "10.0.0.5")) }
      expect_raises(SU::Api::Denied) { client.local_data(rec("web.lab.example", "CNAME", "x.lab.example")) }
      expect_raises(SU::Api::Denied) { client.local_data(rec("web.lab.example", "A", "10.0.0.5", 601_u32)) }
      expect_raises(SU::Api::Denied) { client.local_data_remove("other.example") }
      expect_raises(SU::Api::Denied) { client.local_zone("other.example", "static") }
      expect_raises(SU::Api::Denied) { client.local_zone("lab.example", "always_nxdomain") }
      expect_raises(SU::Api::Denied) { client.local_zone_remove("example") }
      expect_raises(SU::Api::Denied) { client.status }
      expect_raises(SU::Api::Denied) { client.reload }
      ex = expect_raises(SU::Api::Denied) { client.local_data(rec("web.other.example", "A", "10.0.0.5")) }
      ex.command.should eq("local_data")
      ex.what.should eq("web.other.example.")
      fake.requests.should be_empty
    end
  end

  it_on_capsicum "refuses names and data that cannot be rendered safely" do
    memory = MemoryUnbound.new
    with_fake_unbound(memory.handler) do |fake|
      client = unbound_client(configured(UB::Control.new(fake.path)))
      expect_raises(SU::Api::Invalid) { client.local_data(rec("web.lab.example", "A", "not-an-ip")) }
      expect_raises(SU::Api::Invalid) { client.local_data(rec("web.lab.example", "A", "::1")) }
      expect_raises(SU::Api::Invalid) { client.local_data(rec("web.lab.example", "MX", "x mail.lab.example")) }
      expect_raises(SU::Api::Invalid) { client.local_data(rec("web lab.example", "A", "10.0.0.5")) }
      expect_raises(SU::Api::Invalid) { client.local_data(rec("web.lab.example\nreload", "A", "10.0.0.5")) }
      expect_raises(SU::Api::Invalid) { client.local_data_remove("a'b.lab.example") }
      expect_raises(SU::Api::Invalid) { client.local_zone("lab.example", "nonsense") }
      fake.requests.should be_empty
    end
  end

  it_on_capsicum "stops at max_records but lets an identical record through" do
    memory = MemoryUnbound.new
    with_fake_unbound(memory.handler) do |fake|
      client = unbound_client(configured(UB::Control.new(fake.path), max_records: 2))
      client.local_data(rec("a.lab.example", "A", "10.0.0.1"))
      client.local_data(rec("b.lab.example", "A", "10.0.0.2"))
      ex = expect_raises(SU::Api::LimitExceeded) { client.local_data(rec("c.lab.example", "A", "10.0.0.3")) }
      ex.limit.should eq("max_records")
      client.local_data(rec("a.lab.example", "A", "10.0.0.1"))
      memory.data.size.should eq(2)
      client.local_data_remove("b.lab.example")
      client.local_data(rec("c.lab.example", "A", "10.0.0.3"))
    end
  end

  it_on_capsicum "lists only the records below the allowed suffixes" do
    memory = MemoryUnbound.new
    memory.data << "web.lab.example. 3600 IN A 10.0.0.5"
    memory.data << "www.other.example. 3600 IN A 10.9.9.9"
    memory.data << "lab.example.evil.com. 3600 IN A 10.8.8.8"
    with_fake_unbound(memory.handler) do |fake|
      client = unbound_client(configured(UB::Control.new(fake.path)))
      client.list_local_data.map(&.name).should eq(["web.lab.example."])
    end
  end

  it_on_capsicum "reports unbound's own errors and an unreachable control socket" do
    with_fake_unbound(->(_line : String, _data : Array(String)) { "error no such zone\n" }) do |fake|
      client = unbound_client(configured(UB::Control.new(fake.path)))
      ex = expect_raises(SU::Api::CommandFailed) { client.local_zone_remove("lab.example") }
      ex.command.should eq("local_zone_remove")
      ex.response.should contain("no such zone")
    end
    dir = temp_dir
    begin
      client = unbound_client(configured(UB::Control.new(File.join(dir, "absent"), 1.second)))
      expect_raises(SU::Api::Unreachable) { client.local_zone("lab.example", "static") }
    ensure
      FileUtils.rm_rf(dir)
    end
  end

  it_on_capsicum "persists a zone to conf.d, only writing when it changed" do
    memory = MemoryUnbound.new
    conf = temp_dir
    begin
      with_fake_unbound(memory.handler) do |fake|
        persist_dir = open_dir_io(conf)
        client = unbound_client(configured(UB::Control.new(fake.path), persist_dir: persist_dir))
        client.local_zone("lab.example", "static")
        client.local_data(rec("web.lab.example", "A", "10.0.0.5"))
        client.persist("lab.example").should be_true
        text = File.read(File.join(conf, "lab.example.conf"))
        text.should start_with(UB::Config::HEADER)
        text.should contain(%(local-zone: "lab.example." static))
        text.should contain("local-data: 'web.lab.example. 300 IN A 10.0.0.5'")
        (File.info(File.join(conf, "lab.example.conf")).permissions.value & 0o777).should eq(0o644)
        client.persist("lab.example").should be_false
        client.local_data(rec("api.lab.example", "A", "10.0.0.6"))
        client.persist("lab.example").should be_true
        File.read(File.join(conf, "lab.example.conf")).should contain("api.lab.example.")
        Dir.children(conf).should eq(["lab.example.conf"])
        client.unpersist("lab.example").should be_true
        client.unpersist("lab.example").should be_false
        Dir.children(conf).should be_empty
        persist_dir.close
      end
    ensure
      FileUtils.rm_rf(conf)
    end
  end

  it_on_capsicum "keeps the records of a more specific zone out of the parent's file" do
    memory = MemoryUnbound.new
    conf = temp_dir
    begin
      with_fake_unbound(memory.handler) do |fake|
        persist_dir = open_dir_io(conf)
        client = unbound_client(configured(UB::Control.new(fake.path), persist_dir: persist_dir, zone_types: [UB::ZoneType::Static, UB::ZoneType::Transparent]))
        client.local_zone("lab.example", "static")
        client.local_zone("sub.lab.example", "transparent")
        client.local_data(rec("web.lab.example", "A", "10.0.0.5"))
        client.local_data(rec("db.sub.lab.example", "A", "10.0.0.7"))
        client.persist("lab.example")
        client.persist("sub.lab.example")
        parent = File.read(File.join(conf, "lab.example.conf"))
        parent.should contain("web.lab.example.")
        parent.should_not contain("db.sub.lab.example.")
        File.read(File.join(conf, "sub.lab.example.conf")).should contain("db.sub.lab.example.")
        persist_dir.close
      end
    ensure
      FileUtils.rm_rf(conf)
    end
  end

  it_on_capsicum "refuses to persist a zone unbound does not hold, or over a file it did not write" do
    memory = MemoryUnbound.new
    conf = temp_dir
    begin
      with_fake_unbound(memory.handler) do |fake|
        persist_dir = open_dir_io(conf)
        client = unbound_client(configured(UB::Control.new(fake.path), persist_dir: persist_dir))
        ex = expect_raises(SU::Api::NoSuchZone) { client.persist("lab.example") }
        ex.zone.should eq("lab.example.")
        client.local_zone("lab.example", "static")
        File.write(File.join(conf, "lab.example.conf"), "server:\n    interface: 0.0.0.0\n")
        expect_raises(SU::Api::NotManaged) { client.persist("lab.example") }
        expect_raises(SU::Api::NotManaged) { client.unpersist("lab.example") }
        File.read(File.join(conf, "lab.example.conf")).should eq("server:\n    interface: 0.0.0.0\n")
        File.delete(File.join(conf, "lab.example.conf"))
        File.write(File.join(conf, "target"), "x")
        File.symlink("target", File.join(conf, "lab.example.conf"))
        expect_raises(SU::Api::NotManaged) { client.persist("lab.example") }
        expect_raises(SU::Api::NotManaged) { client.unpersist("lab.example") }
        File.read(File.join(conf, "target")).should eq("x")
        expect_raises(SU::Api::Denied) { client.persist("other.example") }
        expect_raises(SU::Api::Invalid) { client.persist("*.lab.example") }
        persist_dir.close
      end
    ensure
      FileUtils.rm_rf(conf)
    end
  end

  it_on_capsicum "serves one command on an already connected socket" do
    memory = MemoryUnbound.new
    with_fake_unbound(memory.handler) do |fake|
      control = UB::Control.connected(UNIXSocket.new(fake.path))
      control.status.running?.should be_true
      expect_raises(UB::ConnectionError) { control.status }
    end
  end

  it_on_capsicum "works in capability mode with a control directory and a conf.d directory" do
    memory = MemoryUnbound.new
    conf = temp_dir
    begin
      with_fake_unbound(memory.handler) do |fake|
        in_sandbox_child do
          fake.release_in_child
          control_dir = FreeBSD::SafeFS.open_dir(File.dirname(fake.path))
          persist_dir = open_dir_io(conf)
          control = UB::Control.at(control_dir, File.basename(fake.path))
          server = configured(control, persist_dir: persist_dir, status: true, reload: true)
          FreeBSD::Capsicum.sandbox!

          # Control by path is refused, control through the descriptor works.
          expect_raises(UB::ConnectionError) { UB::Control.new(fake.path, 1.second).status }
          client = unbound_client(server)
          client.status.running?.should be_true
          client.local_zone("lab.example", "static")
          client.local_data(rec("web.lab.example", "A", "10.0.0.5"))
          listed = client.list_local_data
          fail("list_local_data returned #{listed.inspect}, memory has #{memory.data.inspect}") unless listed.size == 1
          client.persist("lab.example").should be_true
          client.persist("lab.example").should be_false
          client.local_data_remove("web.lab.example")
          client.reload
          client.unpersist("lab.example").should be_true
          client.local_zone_remove("lab.example")
          # Anything outside the descriptors stays out of reach.
          expect_raises(File::Error) { File.open(File.join(conf, "lab.example.conf"), "w") { } }
          expect_raises(SU::Api::Denied) { client.local_data(rec("x.other.example", "A", "10.0.0.5")) }
        end
        memory.zones.should be_empty
        memory.reloads.should eq(1)
        Dir.children(conf).should be_empty
      end
    ensure
      FileUtils.rm_rf(conf)
    end
  end
end
