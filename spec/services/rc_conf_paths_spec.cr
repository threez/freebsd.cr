require "../spec_helper"
require "../privsep/spec_helper"
require "../../src/freebsd/services/rc_conf"
require "file_utils"

private alias RcP = FreeBSD::Services::RcConf

private PVARS  = ["*_enable", "hostname", "ifconfig_*"]
private PFILES = ["/etc/rc.conf", "/etc/rc.conf.d/*", "/usr/local/etc/rc.conf.d/*"]

private RCP_SERVERS = [] of RcP::Server

private def rcp_pair(server : RcP::Server) : {RcP::Api::Client, FreeBSD::Privsep::Edge}
  RCP_SERVERS << server
  a, b = seqpacket_pair
  limits = FreeBSD::Privsep::Limits.new(error_budget: 100_000, error_rate: 10_000)
  FreeBSD::Privsep::Edge.new(b, peer: "main", local: "rc-conf", limits: limits, dispatcher: server).start
  edge = FreeBSD::Privsep::Edge.new(a, peer: "rc-conf", local: "main", limits: limits).start
  {RcP::Api::Client.new(edge), edge}
end

private def rcp_client(server : RcP::Server) : RcP::Api::Client
  rcp_pair(server)[0]
end

private def rcp_target(& : String, String, IO::FileDescriptor, IO::FileDescriptor ->)
  base = File.join(Dir.tempdir, "rc-conf-paths-#{Random::Secure.hex(4)}")
  root = File.join(base, "target")
  outside = File.join(base, "outside")
  Dir.mkdir_p(File.join(root, "etc/defaults"))
  Dir.mkdir_p(File.join(root, "usr/local/etc"))
  Dir.mkdir_p(outside)
  File.write(File.join(root, "etc/defaults/rc.conf"), "sshd_enable=\"NO\"\nhostname=\"\"\n")
  File.write(File.join(root, "etc/rc.conf"), "hostname=\"old\"\n")
  File.write(File.join(root, "etc/passwd"), "root:x\n")
  File.write(File.join(outside, "target"), "OUTSIDE\n")
  etc = File.open(File.join(root, "etc"))
  local = File.open(File.join(root, "usr/local/etc"))
  begin
    yield root, outside, etc, local
  ensure
    RCP_SERVERS.each(&.close)
    RCP_SERVERS.clear
    etc.close
    local.close
    FileUtils.rm_rf(base)
  end
end

private def rcp_server(etc, local, max_value : Int32 = 4096) : RcP::Server
  RcP::Server.new(etc, local, variables: PVARS, files: PFILES, write: true, max_value: max_value)
end

describe "FreeBSD::Services::RcConf paths" do
  it "names the rights of a reading and a writing handler" do
    RcP.directory_rights(false).size.should eq(RcP::READ_RIGHTS.size)
    RcP.directory_rights(true).size.should eq(RcP::WRITE_RIGHTS.size)
    RcP::WRITE_RIGHTS.size.should be > RcP::READ_RIGHTS.size
  end

  it "matches patterns with regex characters literally" do
    RcP::Allow.names?(["a.b*"], "a.bc").should be_true # the dot of the pattern is literal
    RcP::Allow.names?(["a.b*"], "aXbc").should be_false
    RcP::Allow.names?(["a+b"], "a+b").should be_true
    RcP::Allow.names?(["a+b"], "aab").should be_false
    RcP::Allow.names?(["(x)*"], "(x)y").should be_true
    RcP::Allow.names?(["(x)*"], "xy").should be_false
    RcP::Allow.names?(["*"], "a b").should be_false
    RcP::Allow.names?(["*"], "ab\n").should be_false
    RcP::Allow.names?(["ifconfig_*"], "ifconfig_em0\nfoo").should be_false
    RcP::Allow.files?(["/etc/*.conf"], "/etc/a.conf").should be_true
    RcP::Allow.files?(["/etc/*.conf"], "/etc/a.conf\n").should be_false
    RcP::Allow.files?(["/etc/*.conf"], "/etc/sub/a.conf").should be_false
    RcP::Allow.files?(["/etc/a[b]c"], "/etc/a[b]c").should be_true
    RcP::Allow.files?(["/etc/a[b]c"], "/etc/abc").should be_false
  end

  it_on_capsicum "builds a handler on Capsicum directories, closes once, and is closed with its edge" do
    with_trap_capture do |_traps|
      rcp_target do |root, _outside, _etc, _local|
        etc_dir = FreeBSD::Capsicum::Directory.open(File.join(root, "etc"))
        local_dir = FreeBSD::Capsicum::Directory.open(File.join(root, "usr/local/etc"))
        begin
          server = RcP::Server.from(etc_dir, local_dir, variables: PVARS, files: PFILES, write: true)
          client, edge = rcp_pair(server)
          client.get("hostname", nil).should eq("old")
          edge.close
          sleep 50.milliseconds
          server.close # a second close does nothing
          server.close
          alone = RcP::Server.from(etc_dir, variables: PVARS, files: PFILES)
          RCP_SERVERS << alone
          alone.get("hostname", nil).should eq("old")
        ensure
          etc_dir.close
          local_dir.close
        end
      end
    end
  end

  it_on_capsicum "refuses descriptors that are not directories" do
    rcp_target do |root, _outside, etc, _local|
      file = File.open(File.join(root, "etc/passwd"))
      expect_raises(ArgumentError, /not a directory/) { RcP::Server.new(file) }
      lowest = -> { fd = FreeBSD::Privsep.dup_fd(0); LibC.close(fd); fd }
      before = lowest.call
      expect_raises(ArgumentError, /not a directory/) { RcP::Server.new(etc, file) }
      lowest.call.should eq(before) # the first duplicate is closed again
      reader, writer = IO.pipe
      expect_raises(ArgumentError, /not a directory/) { RcP::Server.new(reader) }
      reader.close
      writer.close
      file.close
      etc.rewind
    end
  end

  it_on_capsicum "does not keep a duplicate when the descriptor has too few rights for its narrowing" do
    rcp_target do |root, _outside, _etc, _local|
      poor = FreeBSD::Capsicum::Directory.open(File.join(root, "etc"), rights: [:fstat, :lookup], exact_rights: true)
      begin
        io = IO::FileDescriptor.new(poor.fd, close_on_finalize: false)
        lowest = -> { fd = FreeBSD::Privsep.dup_fd(0); LibC.close(fd); fd } # the lowest free descriptor: a leak moves it
        before = lowest.call
        expect_raises(Exception) { RcP::Server.new(io) }
        lowest.call.should eq(before)
      ensure
        poor.close
      end
    end
  end

  it_on_capsicum "narrows with limit_files, refuses bad and widening lists" do
    with_trap_capture do |_traps|
      rcp_target do |_root, _outside, etc, local|
        client = rcp_client(rcp_server(etc, local))
        expect_raises(RcP::Api::Invalid) { client.limit_files(FreeBSD::Privsep::NameList.new(["/etc/../passwd"])) }
        expect_raises(RcP::Api::Invalid) { client.limit_files(FreeBSD::Privsep::NameList.new([""])) }
        expect_raises(RcP::Api::NotCapable) { client.limit_files(FreeBSD::Privsep::NameList.new(["/etc/passwd"])) }
        expect_raises(RcP::Api::NotCapable) { client.limit_files(FreeBSD::Privsep::NameList.new(["/etc/rc.conf", "/etc/shadow"])) }
        client.limit_files(FreeBSD::Privsep::NameList.new(["/etc/rc.conf"]))
        # the allow-list holds it, but the earlier limit does not
        expect_raises(RcP::Api::NotCapable) { client.limit_files(FreeBSD::Privsep::NameList.new(["/etc/rc.conf", "/etc/rc.conf.d/x"])) }
        client.limit_files(FreeBSD::Privsep::NameList.new([] of String))
        expect_raises(RcP::Api::NotCapable) { client.limit_files(FreeBSD::Privsep::NameList.new(["/etc/rc.conf"])) }
      end
    end
  end

  it_on_capsicum "never lets a value or name become a second assignment" do
    with_trap_capture do |_traps|
      rcp_target do |root, _outside, etc, local|
        client = rcp_client(rcp_server(etc, local))
        hostile = ["x\nsshd_enable=\"YES\"", "x\r\nsshd_enable=\"YES\"", "x\"\nsshd_enable=\"YES", "$(id)", "`id`", "\\", "x\\", "\\\"", "a\0b", "'", "# c", "é", "\t"]
        hostile.each do |value|
          begin
            client.set("hostname", value, nil, nil)
          rescue RcP::Api::Invalid
            next
          end
          client.get("sshd_enable", nil).should be_nil
          client.load(nil)["sshd_enable"].should eq("NO") # the default, not what the value tried to set
        end
        ["hostname=x", "hostname ", " hostname", "hostname\n", "host name", "ifconfig_em0=x", "ifconfig_em0\nx", "x_enable\"", "", "*", "../x"].each do |name|
          expect_raises(RcP::Api::Denied | RcP::Api::Invalid) { client.set(name, "v", nil, nil) }
          expect_raises(RcP::Api::Denied | RcP::Api::Invalid) { client.get(name, nil) }
          expect_raises(RcP::Api::Denied | RcP::Api::Invalid) { client.delete(name, nil, nil) }
        end
        File.read(File.join(root, "etc/rc.conf")).lines.size.should be <= 1
      end
    end
  end

  it_on_capsicum "refuses file and service names that make a path" do
    with_trap_capture do |_traps|
      rcp_target do |root, outside, etc, local|
        client = rcp_client(rcp_server(etc, local))
        ["", "/", "etc/rc.conf", "/etc/rc.conf/", "/etc/rc.conf\0x", "/etc/../etc/passwd", "/etc/rc.conf.d/../passwd",
         "/etc/rc.conf.d/" + "a" * 300, "/usr/local/etc/rc.conf.d/../../../../outside/target", "/etc/rc.conf.d/.", "/etc/rc.conf.d/a/b"].each do |file|
          client.set("sshd_enable", "YES", file, nil)
          # a spelling that normalizes to a listed file is the listed file
          File.read(File.join(root, "etc/rc.conf")).should contain("sshd_enable")
          FileUtils.rm_rf(File.join(root, "etc/rc.conf.d"))
          File.write(File.join(root, "etc/rc.conf"), "hostname=\"old\"\n")
        rescue RcP::Api::Denied | RcP::Api::Invalid | RcP::Api::Failed
        end
        ["", "..", ".", "a/b", "a b", "a\nb", "a" * 300, "x;y", ".hidden", "$(id)", "a`b", "a\e[2J", "a\"b", "a'b", "*"].each do |service|
          begin
            client.set("x_enable", "YES", nil, service)
            fail "service #{service.inspect} was accepted"
          rescue RcP::Api::Denied | RcP::Api::Invalid | RcP::Api::Failed
          end
          expect_raises(RcP::Api::Denied | RcP::Api::Invalid | RcP::Api::Failed) { client.enabled(service) }
          expect_raises(RcP::Api::Denied | RcP::Api::Invalid | RcP::Api::Failed) { client.load(service) }
        end
        File.read(File.join(outside, "target")).should eq("OUTSIDE\n")
        File.read(File.join(root, "etc/passwd")).should eq("root:x\n")
      end
    end
  end

  it_on_capsicum "accepts a value of exactly max_value bytes and a rc.conf.d file name of the longest length" do
    with_trap_capture do |_traps|
      rcp_target do |root, _outside, etc, local|
        client = rcp_client(rcp_server(etc, local, max_value: 8))
        client.set("hostname", "12345678", nil, nil).should be_true
        expect_raises(RcP::Api::Invalid) { client.set("hostname", "123456789", nil, nil) }
        expect_raises(RcP::Api::Invalid) { client.set("hostname", "é" * 5, nil, nil) } # 10 bytes
        client.get("hostname", nil).should eq("12345678")
        File.read(File.join(root, "etc/rc.conf")).should eq("hostname=\"12345678\"\n")
      end
    end
  end
end
