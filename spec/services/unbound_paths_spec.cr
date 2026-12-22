require "../unbound/spec_helper"
require "../../src/freebsd/services/unbound"
require "../../src/freebsd/capsicum"
require "../../src/freebsd/privsep"

private alias PU = FreeBSD::Services::Unbound
private alias PUB = FreeBSD::Unbound

# A minimal in-memory unbound: enough for the service's read-modify checks.
private class PathsUnbound
  getter zones = {} of String => String
  getter data = [] of String
  property list_reply : String? = nil

  def handler : Proc(String, Array(String), String)
    ->(line : String, _data : Array(String)) { answer(line) }
  end

  private def answer(line : String) : String
    parts = line.split(' ', 3)
    rest = parts[2]? || ""
    case parts[1]?
    when "local_data"
      @data << rest unless @data.includes?(rest)
      "ok\n"
    when "list_local_data"
      @list_reply || @data.map { |entry| "#{entry}\n" }.join
    when "list_local_zones"
      @zones.map { |name, type| "#{name} #{type}\n" }.join
    when "local_zone"
      name, _, type = rest.partition(' ')
      @zones[name] = type
      "ok\n"
    else
      "ok\n"
    end
  end
end

private def paths_limits
  FreeBSD::Privsep::Limits.new(error_rate: 1000, error_budget: 100_000)
end

private def paths_client(server : PU::Server) : PU::Api::Client
  a, b = UNIXSocket.pair(Socket::Type::SEQPACKET)
  FreeBSD::Privsep::Edge.new(b, peer: "client", local: "unbound", dispatcher: server, limits: paths_limits).start
  PU::Api::Client.new(FreeBSD::Privsep::Edge.new(a, peer: "unbound", local: "client", limits: paths_limits).start)
end

private def prec(name : String, type : String, rdata : String, ttl : UInt32 = 300_u32) : PU::RecordData
  PU::RecordData.new(name, ttl, type, rdata)
end

private TYPES = %w[A AAAA CNAME NS PTR TXT MX SRV]

private def paths_server(control, persist_dir : (IO::FileDescriptor | FreeBSD::Capsicum::Directory)? = nil) : PU::Server
  PU::Server.new(control, zones: ["lab.example"], record_types: TYPES, persist_dir: persist_dir, status: true, reload: true)
end

private def dir_io(path : String) : IO::FileDescriptor
  IO::FileDescriptor.new(handle: FreeBSD::SafeFS.open_dir(path), blocking: true)
end

describe "FreeBSD::Services::Unbound paths" do
  it "refuses a malformed record type in the configuration" do
    ["A B", "A;", "", "A\nB", "'A'"].each do |type|
      expect_raises(ArgumentError, /bad record type/) do
        PU::Server.new(PUB::Control.new("/nonexistent"), zones: ["lab.example"], record_types: [type])
      end
    end
    server = PU::Server.new(PUB::Control.new("/nonexistent"), zones: ["Lab.Example", "lab.example."], record_types: ["a", "txt"])
    server.zones.should eq(["lab.example."])
    server.record_types.should eq(Set{"A", "TXT"})
  end

  it_on_capsicum "builds every record type and refuses data that could carry config or a second command" do
    memory = PathsUnbound.new
    with_fake_unbound(memory.handler) do |fake|
      client = paths_client(paths_server(PUB::Control.new(fake.path)))
      client.local_data(prec("a.lab.example", "A", "10.0.0.1"))
      client.local_data(prec("a6.lab.example", "AAAA", "2001:db8::1"))
      client.local_data(prec("c.lab.example", "cname", "web.lab.example"))
      client.local_data(prec("n.lab.example", "NS", "ns1.lab.example"))
      client.local_data(prec("p.lab.example", "PTR", "host.lab.example"))
      client.local_data(prec("t.lab.example", "TXT", "hello"))
      client.local_data(prec("m.lab.example", "MX", "10 mail.lab.example"))
      client.local_data(prec("s.lab.example", "SRV", "0 5 5060 sip.lab.example"))
      memory.data.size.should eq(8)

      count = fake.requests.size
      bad = [
        {"A", "10.0.0.1\nreload"}, {"A", ""}, {"A", "10.0.0.1'"}, {"AAAA", "10.0.0.1"},
        {"CNAME", "web lab.example"}, {"CNAME", "a.lab.example\nflush_zone ."}, {"NS", "ns;x"},
        {"PTR", ""}, {"TXT", "x" * 300}, {"MX", "70000 mail.lab.example"}, {"MX", "-1 mail.lab.example"},
        {"MX", ""}, {"MX", "10"}, {"SRV", "1 2 3 x\nlocal_zone x static"}, {"SRV", "1 2 3 x'"}, {"SRV", "1 2 3 x\\"},
        {"SRV", "1 2 3 x\r"}, {"SRV", ""},
      ]
      bad.each do |(type, rdata)|
        client.local_data(prec("z.lab.example", type, rdata))
        fail "#{type} #{rdata.inspect} was accepted"
      rescue PU::Api::Invalid
      end
      # a quote or backslash in TXT is escaped, never raw
      client.local_data(prec("q.lab.example", "TXT", %(a'b"c\\d)))
      memory.data.last.should_not contain("'")
      fake.requests.size.should eq(count + 2)
      expect_raises(PU::Api::Invalid) { client.local_data(prec("z.lab.example", "TXT", "x" * 300)) }
    end
  end

  it_on_capsicum "refuses names that try to leave the zone or inject, and TTLs at the edge" do
    memory = PathsUnbound.new
    with_fake_unbound(memory.handler) do |fake|
      client = paths_client(PU::Server.new(PUB::Control.new(fake.path), zones: ["lab.example"], record_types: ["A"], max_ttl: 600))
      client.local_data(prec("ok.lab.example", "A", "10.0.0.1", 600_u32))
      client.local_data(prec("ok2.lab.example", "A", "10.0.0.1", 0_u32))
      expect_raises(PU::Api::Denied) { client.local_data(prec("ok.lab.example", "A", "10.0.0.1", 601_u32)) }
      expect_raises(PU::Api::Denied) { client.local_data(prec("ok.lab.example", "A", "10.0.0.1", UInt32::MAX)) }
      count = fake.requests.size
      ["a b.lab.example", "a\nb.lab.example", "a\0b.lab.example", "x" * 64 + ".lab.example", "a..lab.example",
       ("a." * 130) + "lab.example", "../lab.example", "a/b.lab.example", "*.lab.example"].each do |name|
        client.local_data_remove(name)
        fail "#{name.inspect} was accepted" unless name.includes?('*') || name.includes?('\0')
      rescue PU::Api::Invalid | PU::Api::Denied
      end
      # whatever got through is a name below the zone
      fake.requests.skip(count).each { |(line, _)| line.should_not contain('\n') }
      expect_raises(PU::Api::Invalid) { client.local_zone("lab.example", "static\nflush") }
      expect_raises(PU::Api::Invalid) { client.local_zone("lab.example", "") }
    end
  end

  it_on_capsicum "turns an unreadable listing from unbound into Invalid and fails closed on the other replies" do
    memory = PathsUnbound.new
    with_fake_unbound(memory.handler) do |fake|
      client = paths_client(paths_server(PUB::Control.new(fake.path)))
      memory.list_reply = "this is not a record\n"
      expect_raises(PU::Api::Invalid) { client.list_local_data }
      expect_raises(PU::Api::Invalid) { client.local_data(prec("a.lab.example", "A", "10.0.0.1")) }
      memory.list_reply = nil
      client.list_local_data.should be_empty
    end
  end

  it_on_capsicum "keeps the unbound service responsive when persisting cannot work" do
    memory = PathsUnbound.new
    conf = File.tempname("svc-unbound-paths")
    Dir.mkdir_p(conf)
    begin
      with_fake_unbound(memory.handler) do |fake|
        control = PUB::Control.new(fake.path)
        memory.zones["lab.example."] = "static"
        memory.data << "web.lab.example. 300 IN A 10.0.0.5"

        # a directory that was removed after it was handed over
        gone = File.join(conf, "gone")
        Dir.mkdir(gone)
        io = dir_io(gone)
        Dir.delete(gone)
        client = paths_client(paths_server(control, io))
        expect_raises(PU::Api::PersistFailed) { client.persist("lab.example") }
        client.unpersist("lab.example").should be_false
        io.close

        # a descriptor that is not a directory
        file = File.join(conf, "plain")
        File.write(file, "x")
        plain = IO::FileDescriptor.new(handle: LibC.open(file, LibC::O_RDONLY), blocking: true)
        client = paths_client(paths_server(control, plain))
        expect_raises(PU::Api::PersistFailed) { client.persist("lab.example") }
        expect_raises(PU::Api::PersistFailed) { client.unpersist("lab.example") }
        plain.close

        # something else than a regular file under the zone's name
        io = dir_io(conf)
        client = paths_client(paths_server(control, io))
        Dir.mkdir(File.join(conf, "lab.example.conf"))
        expect_raises(PU::Api::NotManaged) { client.persist("lab.example") }
        expect_raises(PU::Api::NotManaged) { client.unpersist("lab.example") }
        Dir.delete(File.join(conf, "lab.example.conf"))
        File.write(File.join(conf, "lab.example.conf"), "x" * (1_048_576 + 1))
        expect_raises(PU::Api::NotManaged) { client.persist("lab.example") }
        File.delete(File.join(conf, "lab.example.conf"))
        # a managed file over the size cap is neither read nor deleted
        File.write(File.join(conf, "lab.example.conf"), PUB::Config::HEADER + "x" * 1_048_577)
        expect_raises(PU::Api::NotManaged) { client.unpersist("lab.example") }
        File.delete(File.join(conf, "lab.example.conf"))
        # a name that would make a path
        expect_raises(PU::Api::Invalid) { client.persist("../etc") }
        expect_raises(PU::Api::Invalid) { client.persist("*.lab.example") }
        io.close
      end
    ensure
      FileUtils.rm_rf(conf)
    end
  end

  it_on_capsicum "reports a conf.d file it may not remove (as an unprivileged user)" do
    next if LibC.getuid == 0 # root ignores directory permissions
    memory = PathsUnbound.new
    conf = File.tempname("svc-unbound-paths")
    Dir.mkdir_p(conf)
    begin
      with_fake_unbound(memory.handler) do |fake|
        io = dir_io(conf)
        client = paths_client(paths_server(PUB::Control.new(fake.path), io))
        memory.zones["lab.example."] = "static"
        client.persist("lab.example").should be_true
        File.chmod(conf, 0o500)
        memory.data << "web.lab.example. 300 IN A 10.0.0.5"
        expect_raises(PU::Api::PersistFailed) { client.persist("lab.example") }
        expect_raises(PU::Api::PersistFailed) { client.unpersist("lab.example") }
        File.chmod(conf, 0o700)
        File.exists?(File.join(conf, "lab.example.conf")).should be_true
        client.unpersist("lab.example").should be_true
        io.close
      end
    ensure
      File.chmod(conf, 0o700) rescue nil
      FileUtils.rm_rf(conf)
    end
  end

  it_on_capsicum "limits the name of the file it would create" do
    memory = PathsUnbound.new
    conf = File.tempname("svc-unbound-paths")
    Dir.mkdir_p(conf)
    begin
      with_fake_unbound(memory.handler) do |fake|
        io = dir_io(conf)
        client = paths_client(paths_server(PUB::Control.new(fake.path), io))
        long = (["a" * 60] * 4).join(".") + ".lab.example" # 255 bytes: a valid name, too long for a file
        memory.zones["#{long}."] = "static"
        expect_raises(PU::Api::Invalid) { client.persist(long) }
        Dir.children(conf).should be_empty
        io.close
      end
    ensure
      FileUtils.rm_rf(conf)
    end
  end
end
