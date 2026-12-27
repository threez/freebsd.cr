require "../spec_helper"
require "../../src/freebsd/privsep"

private def desc_open?(fd : Int32) : Bool
  LibC.fcntl(fd, LibC::F_GETFD) >= 0
end

describe "FreeBSD::Capsicum descriptor audit (SBX-8)" do
  it_on_capsicum "lists descriptors with type, path and the close-on-exec flag" do
    path = File.tempname("desc_audit")
    File.write(path, "x")
    inheritable = File.open(path)
    guarded = File.open(path)
    pipe = uninitialized Int32[2]
    begin
      LibC.fcntl(inheritable.fd, LibC::F_SETFD, 0)
      LibC.fcntl(guarded.fd, LibC::F_SETFD, LibC::FD_CLOEXEC)
      LibC.pipe(pipe).should eq 0
      list = FreeBSD::Capsicum.open_descriptors

      a = list.find! { |d| d.fd == inheritable.fd }
      a.cloexec?.should be_false
      a.type.should eq :vnode
      a.path.try { |p| File.basename(p) }.should eq File.basename(path)

      b = list.find! { |d| d.fd == guarded.fd }
      b.cloexec?.should be_true

      list.find! { |d| d.fd == pipe[0] }.type.should eq :pipe
      list.map(&.fd).should contain(0)
      list.find { |d| d.fd == 99 }.should be_nil
    ensure
      inheritable.close
      guarded.close
      LibC.close(pipe[0])
      LibC.close(pipe[1])
      File.delete?(path)
    end
  end

  # A parent can hand over a descriptor and then lower the limit.
  it_on_capsicum "lists descriptors above a lowered RLIMIT_NOFILE" do
    pd = FreeBSD::Capsicum.pdfork do
      LibC.dup2(0, 300)
      limit = LibC::Rlimit.new(rlim_cur: 100, rlim_max: 100)
      next 2 if LibPrivsep.setrlimit(8, pointerof(limit)) != 0 # RLIMIT_NOFILE
      FreeBSD::Capsicum.open_descriptors.any? { |d| d.fd == 300 } ? 0 : 1
    end
    pd.wait(5.seconds).try(&.exit_code).should eq(0)
    pd.close
  end

  it_on_capsicum "closes only inheritable, unkept descriptors of the given set" do
    pipe = uninitialized Int32[2]
    guarded = uninitialized Int32[2]
    begin
      LibC.pipe(pipe).should eq 0
      LibC.pipe(guarded).should eq 0
      LibC.fcntl(guarded[0], LibC::F_SETFD, LibC::FD_CLOEXEC)
      LibC.fcntl(guarded[1], LibC::F_SETFD, LibC::FD_CLOEXEC)
      # Restrict to our own descriptors: the runner holds others (never touch them).
      mine = FreeBSD::Capsicum.open_descriptors.select { |d| [pipe[0], pipe[1], guarded[0], guarded[1]].includes?(d.fd) }
      mine.size.should eq 4

      closed = FreeBSD::Capsicum.close_inherited(keep: [pipe[1]], only: mine)
      closed.should eq [pipe[0]]
      desc_open?(pipe[0]).should be_false
      desc_open?(pipe[1]).should be_true    # kept
      desc_open?(guarded[0]).should be_true # close-on-exec: runtime-style, untouched
      desc_open?(guarded[1]).should be_true
    ensure
      [pipe[0], pipe[1], guarded[0], guarded[1]].each { |fd| LibC.close(fd) if desc_open?(fd) }
    end
  end

  it_on_capsicum "never closes stdio and does not match a reused fd number" do
    pipe = uninitialized Int32[2]
    other = File.open("/dev/null")
    begin
      LibC.pipe(pipe).should eq 0
      snapshot = FreeBSD::Capsicum.open_descriptors.select { |d| d.fd == pipe[0] }
      # Replace the descriptor behind the same number with a different object.
      LibC.dup2(other.fd, pipe[0]).should eq pipe[0]
      FreeBSD::Capsicum.close_inherited(only: snapshot).should eq [] of Int32
      desc_open?(pipe[0]).should be_true
      FreeBSD::Capsicum.close_inherited(keep: [] of Int32, only: [] of FreeBSD::Capsicum::Descriptor).should eq [] of Int32
      desc_open?(0).should be_true
    ensure
      LibC.close(pipe[0])
      LibC.close(pipe[1])
      other.close
    end
  end
end
