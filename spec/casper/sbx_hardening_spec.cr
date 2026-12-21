require "../spec_helper"
require "file_utils"
require "../../src/freebsd/casper/audit_helper"
require "../../src/freebsd/casper/fileargs"
require "../../src/freebsd/casper/pwd"
require "../../src/freebsd/casper/grp"
require "../../src/freebsd/casper/sysctl"

private def sbx_build(fixture : String, bin : String) : Nil
  build = Process.run(CRYSTAL_BIN, ["build", fixture, "-o", bin] + CRYSTAL_BUILD_FLAGS,
    output: Process::Redirect::Inherit, error: Process::Redirect::Inherit)
  build.success?.should be_true
end

describe "casper sandbox hardening" do
  describe "helper wire limits (SBX-3)" do
    it "refuses an oversized op header before allocating it" do
      a, b = UNIXSocket.pair
      server = FreeBSD::Casper::Helper::Server(FreeBSD::Casper::Codec::NVList).new(b)
      a.write_bytes(0x7fff_ffff_u32, IO::ByteFormat::BigEndian)
      a.flush
      expect_raises(IO::Error, /op of 2147483647 bytes/) do
        server.serve { |_op, _payload| Bytes.empty }
      end
    end

    it "refuses an oversized payload header before allocating it" do
      a, b = UNIXSocket.pair
      server = FreeBSD::Casper::Helper::Server(FreeBSD::Casper::Codec::NVList).new(b)
      a.write_bytes(4_u32, IO::ByteFormat::BigEndian)
      a.write("ping".to_slice)
      a.write_bytes(0xffff_fff0_u32, IO::ByteFormat::BigEndian)
      a.flush
      expect_raises(IO::Error, /payload of 4294967280 bytes/) do
        server.serve { |_op, _payload| Bytes.empty }
      end
    end

    it "still serves normal requests and honours a raised max_payload" do
      a, b = UNIXSocket.pair
      server = FreeBSD::Casper::Helper::Server(FreeBSD::Casper::Codec::NVList).new(b)
      server.max_payload = 4_u32 << 20
      spawn { server.serve { |op, payload| "#{op}:#{payload.size}".to_slice } }
      client = FreeBSD::Casper::Helper::Client(FreeBSD::Casper::Codec::NVList).new(a)
      String.new(client.request("ping")).should eq("ping:0")
      String.new(client.request("big", Bytes.new(2 * 1024 * 1024))).should eq("big:2097152")
      client.close
    end
  end

  describe "AuditHelper request checks (SBX-1, SBX-2, SBX-3)" do
    it "allows only the user-space event range by default" do
      FreeBSD::Casper::AuditHelper.event_allowed?(32768_u16, nil).should be_true
      FreeBSD::Casper::AuditHelper.event_allowed?(43002_u16, nil).should be_true
      FreeBSD::Casper::AuditHelper.event_allowed?(6152_u16, nil).should be_false
      FreeBSD::Casper::AuditHelper.event_allowed?(1_u16, nil).should be_false
    end

    it "restricts to the allow-list when one is given" do
      FreeBSD::Casper::AuditHelper.event_allowed?(40000_u16, [40000_u16]).should be_true
      FreeBSD::Casper::AuditHelper.event_allowed?(32768_u16, [40000_u16]).should be_false
    end

    it "validates tokens before libbsm is touched" do
      tok = FreeBSD::Casper::AuditHelper::Token
      req = ->(tokens : Array(FreeBSD::Casper::AuditHelper::Token)) {
        FreeBSD::Casper::AuditHelper::Request.new(event: 32768_u16, tokens: tokens, write: false)
      }
      FreeBSD::Casper::AuditHelper.validate(req.call([tok.text("ok"), tok.return_ok])).should be_nil
      FreeBSD::Casper::AuditHelper.validate(req.call([tok.new(kind: "text")])).should_not be_nil
      FreeBSD::Casper::AuditHelper.validate(req.call([tok.new(kind: "return", status: 1_u64)])).should_not be_nil
      FreeBSD::Casper::AuditHelper.validate(req.call([tok.new(kind: "return", status: 300_u64, retval: 0_u64)])).should_not be_nil
      FreeBSD::Casper::AuditHelper.validate(req.call([tok.new(kind: "bogus")])).should match(/unknown token kind/)
      FreeBSD::Casper::AuditHelper.validate(req.call([tok.address("not an address")])).should match(/invalid address/)
      FreeBSD::Casper::AuditHelper.validate(req.call([tok.subject(0_u64, 0_u64, 0_u64, 0_u64, 1_u64, 0_u64, "bad terminal")])).should match(/terminal/)
      FreeBSD::Casper::AuditHelper.validate(req.call([tok.text("x" * 5000)])).should match(/too long/)
      FreeBSD::Casper::AuditHelper.validate(req.call(Array.new(65) { tok.text("x") })).should match(/too many tokens/)
    end

    it "marks client text and opens every record with a helper-written pid token (SBX-1)" do
      helper = FreeBSD::Casper::AuditHelper
      client = helper.client_text("user=admin")
      client.should eq "sandbox-client: user=admin"
      client.should start_with(FreeBSD::Casper::AuditHelper::CLIENT_TEXT_PREFIX)
      # A client that already writes the helper's marker is prefixed too, so
      # it cannot pass as helper text.
      forged = helper.client_text("audit-helper: client-pid=1 (kernel)")
      forged.should start_with(FreeBSD::Casper::AuditHelper::CLIENT_TEXT_PREFIX)
      forged.should_not start_with(FreeBSD::Casper::AuditHelper::HELPER_TEXT_PREFIX)
      marker = helper.helper_text(4242)
      marker.should start_with(FreeBSD::Casper::AuditHelper::HELPER_TEXT_PREFIX)
      marker.should contain("client-pid=4242")
      marker.should_not start_with(FreeBSD::Casper::AuditHelper::CLIENT_TEXT_PREFIX)
      # Prefixed maximum-size text still fits the 16-bit BSM text length.
      helper.client_text("x" * FreeBSD::Casper::AuditHelper::MAX_TEXT).bytesize.should be < 65535
    end

    it "refuses a request that announces a huge token count without allocating it" do
      builder = FreeBSD::NVList::Builder.new
      builder.field("event", 32768_u64)
      builder.field("write", false)
      builder.field("count", 0x7fff_ffff_u64)
      size = LibC::SizeT.new(0)
      ptr = LibNv.nvlist_pack(builder.to_unsafe, pointerof(size))
      bytes = Bytes.new(ptr.as(UInt8*), size).dup
      LibC.free(ptr)
      nvl = LibNv.nvlist_unpack(bytes.to_unsafe, bytes.size, 0)
      begin
        pull = FreeBSD::NVList::PullParser.new(nvl)
        expect_raises(ArgumentError, /too many tokens/) do
          FreeBSD::Casper::AuditHelper::Request.new(pull)
        end
      ensure
        LibNv.nvlist_destroy(nvl)
      end
    end
  end

  describe "helper isolation and the audit event allow-list (SBX-1, SBX-3, SBX-4, SBX-14)" do
    it_on_capsicum "keeps sibling helpers apart, refuses forbidden events and oversize requests" do
      fixture = File.join(__DIR__, "fixtures", "sbx_hardening.cr")
      bin = File.tempname("sbx_hardening", "")
      begin
        sbx_build(fixture, bin)
        captured = IO::Memory.new
        status = Process.run(bin, output: captured, error: Process::Redirect::Close)
        status.success?.should be_true
        text = captured.to_s
        # Each helper holds exactly its own socket, not its siblings' clients.
        text.should contain("sockets-one=1\n")
        text.should contain("sockets-two=1\n")
        text.should contain("event-kernel=refused: audit event 6152 is not permitted")
        text.should contain("event-unlisted=refused: audit event 32768 is not permitted")
        text.should contain("event-listed=accepted")
        text.should contain("oversize=refused")
        text.should contain("done")
      ensure
        File.delete?(bin)
      end
    end
  end

  describe "services are default-deny (SBX-7)" do
    it_on_capsicum "marks a service limited only once a limit was applied" do
      chan = FreeBSD::Casper::Channel.open
      begin
        pwd = chan.pwd
        pwd.limited?.should be_false
        pwd.limit_cmds("getpwnam")
        pwd.limited?.should be_false # cmds alone do not restrict which users
        pwd.limit_users(names: ["root"])
        pwd.limited?.should be_true

        sysctl = chan.sysctl
        sysctl.limited?.should be_false
        sysctl.limit({"kern.ostype" => FreeBSD::Casper::Service::Sysctl::Mode::Read})
        sysctl.limited?.should be_true

        grp = chan.grp
        grp.limited?.should be_false
        grp.limit_groups(names: ["wheel"])
        grp.limited?.should be_true
      ensure
        chan.close
      end
    end

    it "refuses to compile register_pwd/grp/sysctl without a block or unrestricted: true" do
      {"pwd", "grp", "sysctl"}.each do |service|
        file = File.join(__DIR__, "sbx_tmp_#{service}_#{Random::Secure.hex(4)}.cr")
        File.write(file, <<-CR)
          require "../../src/freebsd/casper"
          require "../../src/freebsd/casper/#{service}"
          FreeBSD::Casper.register_#{service}
          CR
        begin
          err = IO::Memory.new
          status = Process.run(CRYSTAL_BIN, ["build", "--no-codegen", file] + CRYSTAL_BUILD_FLAGS,
            output: Process::Redirect::Close, error: err)
          status.success?.should be_false
          err.to_s.should contain("unrestricted: true")
        ensure
          File.delete?(file)
        end
      end
    end

    it "compiles when the caller says unrestricted: true or narrows in a block" do
      file = File.join(__DIR__, "sbx_tmp_ok_#{Random::Secure.hex(4)}.cr")
      File.write(file, <<-CR)
        require "../../src/freebsd/casper"
        require "../../src/freebsd/casper/pwd"
        require "../../src/freebsd/casper/sysctl"
        FreeBSD::Casper.register_pwd(unrestricted: true)
        FreeBSD::Casper.register_sysctl { |s| s.limit({"kern.ostype" => FreeBSD::Casper::Service::Sysctl::Mode::Read}) }
        CR
      begin
        err = IO::Memory.new
        status = Process.run(CRYSTAL_BIN, ["build", "--no-codegen", file] + CRYSTAL_BUILD_FLAGS,
          output: Process::Redirect::Close, error: err)
        status.success?.should be_true
      ensure
        File.delete?(file)
      end
    end
  end

  describe "fileargs (SBX-9, SBX-10)" do
    it_on_capsicum "limits the descriptors it hands out to read-only rights by default" do
      in_sandbox_child do
        fa = FreeBSD::Casper::Service::FileArgs.create(["/etc/hosts"], flags: LibC::O_RDONLY)
        FreeBSD::Capsicum.sandbox!
        fd = fa.open_fd("/etc/hosts")
        rights = FreeBSD::Capsicum::Capability::Rights.of(fd)
        rights.includes?(:read).should be_true
        rights.includes?(:fstat).should be_true
        rights.includes?(:write).should be_false
        rights.includes?(:fchmod).should be_false
        rights.includes?(:fchown).should be_false
        rights.includes?(:ftruncate).should be_false
        LibC.fchmod(fd, 0o777).should eq(-1)
        LibC.close(fd)
      end
    end

    it_on_capsicum "can be asked for explicit rights or for none (old behaviour)" do
      in_sandbox_child do
        narrow = FreeBSD::Capsicum::Capability::Rights.new(:read, :fstat)
        fa1 = FreeBSD::Casper::Service::FileArgs.create(["/etc/hosts"], flags: LibC::O_RDONLY, rights: narrow)
        fa2 = FreeBSD::Casper::Service::FileArgs.create(["/etc/hosts"], flags: LibC::O_RDONLY, unlimited_rights: true)
        FreeBSD::Capsicum.sandbox!
        fd1 = fa1.open_fd("/etc/hosts")
        FreeBSD::Capsicum::Capability::Rights.of(fd1).includes?(:seek).should be_false
        fd2 = fa2.open_fd("/etc/hosts")
        FreeBSD::Capsicum::Capability::Rights.of(fd2).includes?(:fchmod).should be_true
        LibC.close(fd1)
        LibC.close(fd2)
      end
    end

    it_on_capsicum "does not follow a symlink in a declared path unless follow_symlinks: true (SBX-9)" do
      dir = File.join(Dir.tempdir, "crspec_fa_#{Process.pid}_#{Random.rand(1_000_000)}")
      Dir.mkdir_p(dir)
      begin
        File.write(File.join(dir, "real"), "secret")
        link = File.join(dir, "link")
        File.symlink(File.join(dir, "real"), link)
        in_sandbox_child do
          closed = FreeBSD::Casper::Service::FileArgs.create([link], flags: LibC::O_RDONLY)
          opened = FreeBSD::Casper::Service::FileArgs.create([link], flags: LibC::O_RDONLY, follow_symlinks: true)
          FreeBSD::Capsicum.sandbox!
          expect_raises(::File::Error) { closed.open_fd(link) }
          fd = opened.open_fd(link)
          fd.should be > 0
          LibC.close(fd)
        end
      ensure
        FileUtils.rm_rf(dir)
      end
    end

    it_on_capsicum "rejects a path with a NUL byte" do
      in_sandbox_child do
        fa = FreeBSD::Casper::Service::FileArgs.create(["/etc/hosts"], flags: LibC::O_RDONLY,
          fa_flags: FreeBSD::Casper::Service::FileArgs::OPEN | FreeBSD::Casper::Service::FileArgs::LSTAT)
        FreeBSD::Capsicum.sandbox!
        expect_raises(ArgumentError) { fa.open_fd("/etc/hosts\0.png") }
        expect_raises(ArgumentError) { fa.lstat("/etc/hosts\0.png") }
        fa.open_fd("/etc/hosts").should be > 0
      end
    end
  end
end
