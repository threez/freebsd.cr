require "./spec_helper"

describe FreeBSD::Privsep do
  it_on_capsicum "exits with status 70 and a report when no trap handler is installed" do
    FreeBSD::Privsep.reset_handlers
    read, write = IO.pipe
    pid = LibC.fork
    raise "fork failed" if pid < 0
    if pid == 0
      FreeBSD::Capsicum.after_fork_child
      LibC.dup2(write.fd, 2)
      FreeBSD::Privsep.trap!(FreeBSD::Privsep::TrapEvent.new("svc", "peer", "because", FreeBSD::Privsep::TrapKind::Violation))
      LibC._exit(0) # not reached
    end
    write.close
    LibC.waitpid(pid, out status, 0)
    ((status >> 8) & 0xff).should eq(70)
    read.gets_to_end.should eq("privsep[svc]: trap (violation) peer=peer: because\n")
  end

  it_on_capsicum "runs a peer-gone handler, and ignores peer-gone without one" do
    FreeBSD::Privsep.reset_handlers
    event = FreeBSD::Privsep::TrapEvent.new("a", "b", "EOF", FreeBSD::Privsep::TrapKind::PeerGone)
    FreeBSD::Privsep.peer_gone!(event) # no handler: nothing happens
    seen = [] of String
    FreeBSD::Privsep.on_peer_gone { |e| seen << e.reason }
    begin
      FreeBSD::Privsep.peer_gone!(event)
      seen.should eq(["EOF"])
    ensure
      FreeBSD::Privsep.reset_handlers
    end
  end

  it_on_capsicum "wipes writable buffers only" do
    buf = Bytes[1, 2, 3]
    FreeBSD::Privsep.wipe(buf)
    buf.should eq(Bytes[0, 0, 0])
    FreeBSD::Privsep.wipe(Bytes.empty)
    ro = Bytes.new("abc".to_unsafe, 3, read_only: true)
    FreeBSD::Privsep.wipe(ro)
    String.new(ro).should eq("abc")
  end

  it_on_capsicum "duplicates descriptors close-on-exec and reports failure" do
    r, w = IO.pipe
    copy = FreeBSD::Privsep.keep_fd(w.fd)
    copy.should_not eq(w.fd)
    LibC.fcntl(copy, LibC::F_GETFD).should eq(LibC::FD_CLOEXEC)
    LibC.close(copy)
    expect_raises(IO::Error, /F_DUPFD_CLOEXEC/) { FreeBSD::Privsep.dup_fd(-1) }
    r.close
  end

  it_on_capsicum "limits a descriptor's rights, with or without the I/O rights" do
    r, w = IO.pipe
    FreeBSD::Privsep.limit_fd(w.fd, [:write])
    FreeBSD::Privsep.limit_fd(r.fd, [:read], exact: true)
    w.puts "still writable"
    w.flush
    r.close
  end

  it_on_capsicum "knows which processes are restarting" do
    FreeBSD::Privsep.restarting?("x-unknown").should be_false
    FreeBSD::Privsep.mark_restarting("x-known", true)
    FreeBSD::Privsep.restarting?("x-known").should be_true
    FreeBSD::Privsep.mark_restarting("x-known", false)
    FreeBSD::Privsep.restarting?("x-known").should be_false
  end
end
