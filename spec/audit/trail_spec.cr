require "../spec_helper"
require "file_utils"
require "../../src/freebsd/audit"

private alias Trail = FreeBSD::Audit::Trail

{% if flag?(:freebsd) %}
  # libbsm's token constructors and au_close_buffer(3), which assembles a
  # record without submitting it: real BSM bytes without auditd.
  lib LibBsmSpec
    alias AuToken = LibBsm::AuToken
    fun au_close_buffer(d : Int32, event : UInt16, buffer : UInt8*, buflen : LibC::SizeT*) : Int32
    fun au_to_path(path : LibC::Char*) : AuToken
    fun au_to_arg32(n : UInt8, text : LibC::Char*, v : UInt32) : AuToken
    fun au_to_arg64(n : UInt8, text : LibC::Char*, v : UInt64) : AuToken
    fun au_to_exec_args(argv : LibC::Char**) : AuToken
    fun au_to_exec_env(envp : LibC::Char**) : AuToken
    fun au_to_zonename(name : LibC::Char*) : AuToken
    fun au_to_iport(port : UInt16) : AuToken
    fun au_to_seq(n : LibC::Long) : AuToken
    fun au_to_exit(ret : Int32, err : Int32) : AuToken
    fun au_to_return64(status : UInt8, v : UInt64) : AuToken
    fun au_to_newgroups(n : UInt16, groups : UInt32*) : AuToken
    fun au_to_opaque(data : LibC::Char*, size : UInt16) : AuToken
    fun au_to_sock_inet32(so : LibC::SockaddrIn*) : AuToken
    fun au_to_sock_inet128(so : LibC::SockaddrIn6*) : AuToken
    fun au_to_sock_unix(so : LibC::SockaddrUn*) : AuToken
    fun au_to_socket_ex(domain : UInt16, type : UInt16, local : LibC::Sockaddr*, remote : LibC::Sockaddr*) : AuToken
    fun au_to_process32(auid : UInt32, euid : UInt32, egid : UInt32, ruid : UInt32, rgid : UInt32, pid : Int32, sid : UInt32, tid : LibBsm::AuTid*) : AuToken
    fun au_to_ipc(type : UInt8, id : Int32) : AuToken
    fun au_errno_to_bsm(error : Int32) : UInt8
  end
{% end %}

# Builds one record with libbsm; the block writes tokens into descriptor d.
private def bsm_record(event : UInt16, & : Int32 ->) : Bytes
  {% if flag?(:freebsd) %}
    d = LibBsm.au_open
    raise "au_open failed" if d < 0
    yield d
    buffer = Bytes.new(8192)
    size = LibC::SizeT.new(buffer.size)
    raise "au_close_buffer failed" unless LibBsmSpec.au_close_buffer(d, event, buffer.to_unsafe, pointerof(size)) == 0
    buffer[0, size].dup
  {% else %}
    raise "FreeBSD only"
  {% end %}
end

private def put(d : Int32, token) : Nil
  raise "au_write failed" unless LibBsm.au_write(d, token) == 0
end

private def strings(list : Array(String)) : Array(Pointer(UInt8))
  list.map(&.to_unsafe) + [Pointer(UInt8).null]
end

# An execve-like record with most token kinds the kernel writes.
private def exec_record : Bytes
  bsm_record(23_u16) do |d|                                       # AUE_EXECVE
    tid = LibBsm::AuTid.new(port: 7_u32, machine: 0x0100007f_u32) # 127.0.0.1 as stored
    put d, LibBsm.au_to_subject32(1001_u32, 0_u32, 0_u32, 1001_u32, 1001_u32, 4242, 99_u32, pointerof(tid))
    put d, LibBsmSpec.au_to_path("/usr/bin/true")
    put d, LibBsmSpec.au_to_arg32(1_u8, "flags", 0x10_u32)
    argv = strings(["/usr/bin/true", "-x"])
    put d, LibBsmSpec.au_to_exec_args(argv.to_unsafe)
    env = strings(["PATH=/bin", "HOME=/root"])
    put d, LibBsmSpec.au_to_exec_env(env.to_unsafe)
    put d, LibBsmSpec.au_to_zonename("web")
    put d, LibBsm.au_to_text("hello")
    put d, LibBsm.au_to_return32(0_u8, 0_u32)
  end
end

private def failed_record(text : String, auid = 1001_u32) : Bytes
  bsm_record(32768_u16) do |d|
    tid6 = LibBsm::AuTidAddr.new(at_port: 3_u32, at_type: 16_u32)
    LibBsm.inet_pton(28, "2001:db8::1", tid6.at_addr.to_unsafe.as(Void*))
    put d, LibBsm.au_to_subject32_ex(auid, 80_u32, 80_u32, 80_u32, 80_u32, 77, 5_u32, pointerof(tid6))
    put d, LibBsm.au_to_text(text)
    in6 = LibC::In6Addr.new
    LibBsm.inet_pton(28, "2001:db8::7", pointerof(in6).as(Void*))
    put d, LibBsm.au_to_in_addr_ex(pointerof(in6))
    put d, LibBsm.au_to_return32(LibBsmSpec.au_errno_to_bsm(Errno::EACCES.value), UInt32::MAX)
  end
end

private def praudit(bytes : Bytes) : Array(String)?
  return unless File::Info.executable?("/usr/sbin/praudit")
  output = IO::Memory.new
  status = Process.run("/usr/sbin/praudit", ["-n"], input: IO::Memory.new(bytes), output: output)
  status.success? ? output.to_s.lines : nil
end

# A file token as auditd(8) writes at both ends of a trail.
private def file_token(name : String) : Bytes
  io = IO::Memory.new
  io.write_byte(0x11_u8)
  io.write_bytes(1_765_000_000_u32, IO::ByteFormat::BigEndian)
  io.write_bytes(250_u32, IO::ByteFormat::BigEndian)
  io.write_bytes((name.bytesize + 1).to_u16, IO::ByteFormat::BigEndian)
  io << name
  io.write_byte(0_u8)
  io.to_slice
end

describe FreeBSD::Audit::Trail do
  it "decodes a hand-made record" do
    io = IO::Memory.new
    io.write_byte(0x14_u8) # header32
    io.write_bytes(37_u32, IO::ByteFormat::BigEndian)
    io.write_byte(11_u8)
    io.write_bytes(32768_u16, IO::ByteFormat::BigEndian)
    io.write_bytes(0_u16, IO::ByteFormat::BigEndian)
    io.write_bytes(1_700_000_000_u32, IO::ByteFormat::BigEndian)
    io.write_bytes(123_u32, IO::ByteFormat::BigEndian)
    io.write_byte(0x28_u8) # text "hi"
    io.write_bytes(3_u16, IO::ByteFormat::BigEndian)
    io << "hi\0"
    io.write_byte(0x27_u8) # return32 success, 5
    io.write_byte(0_u8)
    io.write_bytes(5_u32, IO::ByteFormat::BigEndian)
    io.write_byte(0x13_u8) # trailer
    io.write_bytes(0xb105_u16, IO::ByteFormat::BigEndian)
    io.write_bytes(37_u32, IO::ByteFormat::BigEndian)
    io.size.should eq(37)

    record = Trail.parse(io.to_slice).first
    record.event.should eq(32768)
    record.header.version.should eq(11)
    record.time.should eq(Time.unix(1_700_000_000) + 123.milliseconds)
    record.texts.should eq(["hi"])
    record.return_token.try(&.value).should eq(5)
    record.success?.should be_true
    record.error.should be_nil
    record.tokens.map(&.name).should eq(["header", "text", "return", "trailer"])
    record.to_line.should start_with("header,37,11,")
    record.to_line.should end_with(",text,hi,return,success,5,trailer,37")
  end

  it "decodes the tokens libbsm writes, like praudit(1)" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    bytes = exec_record
    record = Trail.parse(bytes).first
    record.event_name.should eq("AUE_EXECVE")
    record.description.should eq("execve(2)")
    record.classes.should contain("ex")
    subject = record.subject.not_nil!
    subject.auid.should eq(1001)
    subject.euid.should eq(0)
    subject.pid.should eq(4242)
    subject.session.should eq(99)
    subject.terminal_port.should eq(7)
    subject.terminal_address.should eq("127.0.0.1")
    record.process.should be_nil
    record.paths.should eq(["/usr/bin/true"])
    record.arguments.first.text.should eq("flags")
    record.arguments.first.value.should eq(0x10)
    record.exec_args.should eq(["/usr/bin/true", "-x"])
    record.exec_env.should eq(["PATH=/bin", "HOME=/root"])
    record.jail.should eq("web")
    record.texts.should eq(["hello"])
    record.success?.should be_true
    record.bytes.should eq(bytes)

    # Every line but the header (praudit prints the time in UTC in its
    # sandbox) matches `praudit -n`.
    if expected = praudit(bytes)
      record.to_s.lines[1..].should eq(expected[1..])
    end
  end

  it "decodes sockets, groups, IPv6 subjects and failures" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    local = Socket::IPAddress.new("192.0.2.1", 80)
    remote = Socket::IPAddress.new("198.51.100.2", 4000)
    six = Socket::IPAddress.new("2001:db8::2", 443)
    unix = Socket::UNIXAddress.new("/var/run/x.sock")
    bytes = bsm_record(32768_u16) do |d|
      tid = LibBsm::AuTid.new(port: 0_u32, machine: 0_u32)
      put d, LibBsmSpec.au_to_process32(5_u32, 6_u32, 7_u32, 8_u32, 9_u32, 10, 11_u32, pointerof(tid))
      put d, LibBsmSpec.au_to_arg64(2_u8, "len", 0x1234_u64)
      put d, LibBsmSpec.au_to_iport(0x1f90_u16)
      put d, LibBsmSpec.au_to_seq(77)
      put d, LibBsmSpec.au_to_exit(3, 0)
      groups = [0_u32, 5_u32]
      put d, LibBsmSpec.au_to_newgroups(2_u16, groups.to_unsafe)
      put d, LibBsmSpec.au_to_opaque("ab", 2_u16)
      put d, LibBsmSpec.au_to_ipc(1_u8, 42)
      put d, LibBsmSpec.au_to_sock_inet32(local.to_unsafe.as(LibC::SockaddrIn*))
      put d, LibBsmSpec.au_to_sock_inet128(six.to_unsafe.as(LibC::SockaddrIn6*))
      put d, LibBsmSpec.au_to_sock_unix(unix.to_unsafe.as(LibC::SockaddrUn*))
      put d, LibBsmSpec.au_to_socket_ex(2_u16, 2_u16, local.to_unsafe, remote.to_unsafe) # BSM AF_INET, SOCK_STREAM
      put d, LibBsmSpec.au_to_return64(0_u8, 9_u64)
    end
    record = Trail.parse(bytes).first
    record.subject.should be_nil
    process = record.process.not_nil!
    {process.auid, process.euid, process.pid, process.session}.should eq({5, 6, 10, 11})
    record.arguments.first.value.should eq(0x1234)
    record.first?(Trail::IPort).try(&.port).should eq(0x1f90)
    record.first?(Trail::Sequence).try(&.number).should eq(77)
    record.first?(Trail::Exit).try { |token| {token.status, token.value} }.should eq({0, 3})
    record.first?(Trail::Groups).try(&.groups).should eq([0, 5])
    record.first?(Trail::Opaque).try(&.data).should eq("ab".to_slice)
    record.first?(Trail::IPCToken).try(&.ipc_id).should eq(42)
    sockets = record.sockets
    sockets.size.should eq(4)
    sockets[0].local.should eq(local)
    sockets[1].local.should eq(six) # true port, not libbsm's swapped one
    sockets[2].path.should eq("/var/run/x.sock")
    sockets[3].domain.should eq(Socket::Family::INET.value)
    sockets[3].type.should eq(Socket::Type::STREAM.value)
    sockets[3].local.should eq(local)
    sockets[3].remote.should eq(remote)
    record.return_token.try(&.value).should eq(9)

    failed = Trail.parse(failed_record("denied")).first
    failed.success?.should be_false
    failed.error.should eq(Errno::EACCES)
    subject = failed.subject.not_nil!
    subject.extended?.should be_true
    subject.terminal_address.should eq("2001:db8::1")
    failed.addresses.should eq(["2001:db8::7"])
    failed.to_s.lines[1].should eq("subject_ex,1001,80,80,80,80,77,5,3,2001:db8::1")
    failed.to_s.lines.should contain("return,failure : Permission denied,4294967295")
    if expected = praudit(bytes)
      lines = record.to_s.lines
      # praudit names the IPC type, prints exit's status as text, ports in
      # hex for the extended socket and libbsm's swapped IPv6 port.
      skip = {"IPC", "exit", "socket", "socket-inet6"}
      lines[1..].zip(expected[1..]).each do |ours, theirs|
        ours.should eq(theirs) unless ours.split(',').first.in?(skip)
      end
    end
  end

  it "reads trail files with file tokens" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    dir = File.tempname("craudit")
    Dir.mkdir_p(dir)
    begin
      trail = File.join(dir, "20261213220000.20261213230000")
      File.write(trail, file_token("20261213220000.not_terminated") + exec_record + failed_record("one") +
                        failed_record("two", auid: 7_u32) + file_token("20261213230000"))
      File.write(File.join(dir, "20261213230000.not_terminated"), file_token("x"))
      File.write(File.join(dir, "notes.txt"), "")
      File.symlink(File.join(dir, "20261213230000.not_terminated"), File.join(dir, "current"))

      Trail.files(dir).map { |path| File.basename(path) }.should eq(["20261213220000.20261213230000", "20261213230000.not_terminated"])
      Trail.current(dir).try { |path| File.basename(path) }.should eq("20261213230000.not_terminated")
      Trail.current(File.join(dir, "missing")).should be_nil

      records = Trail.records(trail)
      records.map(&.event_name).should eq(["AUE_EXECVE", "32768", "32768"])
      Trail.open(trail) do |reader|
        reader.to_a.size.should eq(3)
        reader.file_tokens.map(&.path).should eq(["20261213220000.not_terminated", "20261213230000"])
        reader.file_tokens.first.time.should eq(Time.unix(1_765_000_000) + 250.milliseconds)
      end
      Trail.records(trail, Trail::Filter.new(success: false)).flat_map(&.texts).should eq(["one", "two"])
      Trail.records(trail, Trail::Filter.new(auid: 7_u32)).flat_map(&.texts).should eq(["two"])
      Trail.records(trail, Trail::Filter.new(events: ["execve"])).size.should eq(1)
      Trail.records(trail, Trail::Filter.new(events: [32768])).size.should eq(2)
      Trail.records(trail, Trail::Filter.new(classes: ["ex"])).size.should eq(1)
      Trail.records(trail, Trail::Filter.new(jail: "web")).size.should eq(1)
      Trail.records(trail, Trail::Filter.new(jail: "")).size.should eq(2)
      Trail.records(trail, Trail::Filter.new(euid: 80_u32, pid: 77)).size.should eq(2)
      Trail.records(trail, Trail::Filter.new(since: Time.utc + 1.hour)).should be_empty
      Trail::Filter.new.empty?.should be_true
      expect_raises(FreeBSD::Audit::InvalidArgumentError, /unknown audit event/) { Trail::Filter.new(events: ["nosuchevent"]) }

      # Any IO works, e.g. a pipe from auditreduce(1).
      reader = Trail::Reader.new(IO::Memory.new(File.read(trail).to_slice))
      reader.count { true }.should eq(3)
    ensure
      FileUtils.rm_rf(dir)
    end
  end

  it "rejects truncated and foreign data" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    bytes = exec_record
    expect_raises(Trail::ParseError, /truncated/) { Trail.parse(bytes[0, bytes.size - 3]) }
    expect_raises(Trail::ParseError, /expected a BSM header/) { Trail.parse("hello".to_slice) }
    expect_raises(Trail::ParseError, /bad record size/) { Trail.parse(Bytes[0x14, 0, 0, 0, 2]) }
    expect_raises(Trail::ParseError, /starts with a header/) { Trail::Record.parse(Bytes[0x28, 0, 1, 0]) }
    Trail.parse(Bytes.empty).should be_empty
  end

  it "knows audit events and classes" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    FreeBSD::Audit.event_info(23).try(&.name).should eq("AUE_EXECVE")
    FreeBSD::Audit.event_info?("execve").try(&.number).should eq(23)
    FreeBSD::Audit.event_info?("AUE_EXECVE").not_nil!.classes.should contain("ex")
    FreeBSD::Audit.event_info(65000).should be_nil
    FreeBSD::Audit.event_label(23).should eq("execve(2)")
    FreeBSD::Audit.event_label(65000).should eq("65000")
    FreeBSD::Audit.event_class?("lo").try(&.mask).should eq(0x1000)
    FreeBSD::Audit.class_mask("lo,ex").should eq({0x40001000_u32, 0x40001000_u32})
    FreeBSD::Audit.class_mask("+fw,-fr").should eq({0x2_u32, 0x1_u32})
    FreeBSD::Audit.class_mask(["all", "^ex", "^-lo"]).should eq({0xbfffffff_u32, 0xbfffefff_u32})
    FreeBSD::Audit.class_mask("").should eq({0_u32, 0_u32})
    FreeBSD::Audit.class_names(0x40001000_u32).should eq(["lo", "ex"])
    FreeBSD::Audit.class_names(UInt32::MAX).should eq(["all"])
    expect_raises(FreeBSD::Audit::InvalidArgumentError, /unknown audit class "nope"/) { FreeBSD::Audit.class_mask("nope") }
  end

  it "parses audit_event(5) and audit_class(5)" do
    events = FreeBSD::Audit.parse_events("# comment\n1:AUE_EXIT:exit(2):pc\n\n32800:AUE_openssh:OpenSSH login:lo,aa\nbad line\n")
    events.keys.should eq([1_u16, 32800_u16])
    events[32800].classes.should eq(["lo", "aa"])
    classes = FreeBSD::Audit.parse_classes("0x00001000:lo:login_logout\n0xffffffff:all:all flags set\n#x\n")
    classes.map(&.name).should eq(["lo", "all"])
    classes.first.mask.should eq(0x1000)
  end

  it "needs root and auditing for auditpipe(4)" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    pending!("root can open the pipe") if LibC.getuid == 0 && File.exists?(FreeBSD::Audit::Pipe::DEVICE)
    expect_raises(FreeBSD::Audit::Error) { FreeBSD::Audit::Pipe.open }
  end
end
