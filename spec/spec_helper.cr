require "spec"
require "../src/freebsd/casper"
require "../src/freebsd/pkg"

# Skip examples that need a working Capsicum/libcasper when running on a
# non-supporting platform. Use `it_on_capsicum "does X" do ... end` instead of
# the bare `it`.
macro it_on_capsicum(description, &block)
  {% if flag?(:freebsd) || flag?(:dragonfly) %}
    it {{ description }} do
      {{ block.body }}
    end
  {% else %}
    pending {{ description }} + " (requires FreeBSD)"
  {% end %}
end

# SPEC_TRACE=1 names each example on stderr before it runs (with the time),
# so a spec that hangs in CI shows by name even when the run is killed.
DIAG_LAST_DIRS = [] of Int32

if ENV["SPEC_TRACE"]?
  Spec.around_each do |example|
    STDERR.puts "#{Time.utc.to_s("%H:%M:%S")} > #{example.example.file.sub(Dir.current + "/", "")}:#{example.example.line} #{example.example.description}"
    STDERR.flush
    example.run
    # TEMP-DIAG: directory descriptors held by the runner after the example
    if ENV["SPEC_DIAG"]?
      dirs = [] of Int32
      (3..300).each do |fd|
        if LibC.fstat(fd, out st) == 0 && (st.st_mode & 0o170000) == 0o040000
          dirs << fd
        end
      end
      STDERR.puts "DIRFDS #{dirs}" if dirs != DIAG_LAST_DIRS
      DIAG_LAST_DIRS.replace(dirs)
    end
  end
end

# True iff the running OS supports Capsicum at all. Specs branch on this
# directly when they want to vary expectations rather than skip.
CAPSICUM_OS = {{ flag?(:freebsd) || flag?(:dragonfly) }}

# Skip examples that need a working local package database.
# Use `it_on_pkg "does X" do ... end` instead of the bare `it`.
private def pkg_db_accessible? : Bool
  {% if flag?(:freebsd) %}
    File::Info.readable?("/var/db/pkg/local.sqlite")
  {% else %}
    false
  {% end %}
end

private def pkg_db_writable? : Bool
  {% if flag?(:freebsd) %}
    File::Info.writable?("/var/db/pkg/local.sqlite")
  {% else %}
    false
  {% end %}
end

PKG_DB          = pkg_db_accessible?
PKG_DB_WRITABLE = pkg_db_writable?

macro it_on_pkg(description, &block)
  {% if flag?(:freebsd) %}
    it {{ description }} do
      next unless PKG_DB
      {{ block.body }}
    end
  {% else %}
    pending {{ description }} + " (requires FreeBSD)"
  {% end %}
end

# Like `it_on_pkg` but also skips when the pkg database is not writable
# (i.e. when not running as root or with appropriate permissions).
macro it_on_pkg_write(description, &block)
  {% if flag?(:freebsd) %}
    it {{ description }} do
      next unless PKG_DB && PKG_DB_WRITABLE
      {{ block.body }}
    end
  {% else %}
    pending {{ description }} + " (requires FreeBSD and write access to pkg database)"
  {% end %}
end

# Run `block` in a forked child suitable for `FreeBSD::Capsicum.sandbox!` testing.
#
# Because `cap_enter(2)` is one-way per process, anything that calls
# `FreeBSD::Capsicum.sandbox!` must run in a forked child or it would render the test
# runner unusable. Uses `FreeBSD::Capsicum.pdfork` so the child is controlled via a
# process descriptor rather than a PID. This helper handles three things
# the bare fork pattern gets wrong:
#
# 1. The block runs inside `begin/rescue`. Any uncaught exception in the
#    child (including `Spec::AssertionFailed` from `should` matchers and
#    `expect_raises`) is serialized through a pipe and re-raised in the parent
#    — so you see *why* the child failed, not just "exit code 1".
# 2. The pipe uses a length-prefixed protocol (4-byte message length followed
#    by the error string) so the parent reads exactly what the child wrote,
#    regardless of any grandchildren (e.g. libcasper service workers, Helper
#    server processes) that inherited the write end.
# 3. Optionally, `before_wait` runs in the parent concurrently with the
#    child (useful when the parent owns a peer the child needs to talk to,
#    e.g. a `TCPServer.accept` for a Net spec).
#
# ```
# it_on_capsicum "blocks global namespace access after sandboxing" do
#   in_sandbox_child do
#     FreeBSD::Capsicum.sandbox!
#     expect_raises(File::Error) { File.open("/etc/hosts", "r") { } }
#   end
# end
# ```
def in_sandbox_child(*, before_wait : (-> Nil)? = nil, &block : -> _) : Nil
  reader, writer = IO.pipe
  child_block = block
  pd_fd = 0
  raw_pid = LibC::PidT.new(0)

  {% if flag?(:freebsd) || flag?(:dragonfly) %}
    raw_pid = LibPdfork.pdfork(pointerof(pd_fd), 0)
    raise RuntimeError.new("pdfork failed: #{Errno.value}") if raw_pid < 0

    if raw_pid == 0
      # Child: reinitialize the event loop and signal handlers, then restore
      # SIGPIPE to SIG_IGN so that writes to sockets whose peer has exited
      # (e.g. a Helper grandchild that finished serving) raise IO::Error
      # instead of killing the child.
      #
      # `Process.after_fork_child_callbacks` only exists when compiled with
      # `-D without_mt`: Crystal's multithreaded runtime (the default since
      # Crystal 1.21) cannot safely resume after a raw `fork`/`pdfork` — the
      # stdlib no longer even defines the event-loop/signal reinit hooks this
      # relies on in that mode (see `Process.fork`, which refuses to compile
      # under multithreading for the same reason). This binary — and every
      # fixture built below via `CRYSTAL_BUILD_FLAGS` — must therefore be
      # compiled with `-D without_mt` (see the Makefile and CI workflow).
      FreeBSD::Capsicum.after_fork_child
      LibC.signal(Signal::PIPE.value, LibC::SIG_IGN)
      reader.close
      begin
        child_block.call
        # success: zero-length message
        writer.write_bytes(0_u32, IO::ByteFormat::BigEndian)
      rescue ex
        msg = ex.inspect_with_backtrace
        bytes = msg.to_slice
        writer.write_bytes(bytes.size.to_u32, IO::ByteFormat::BigEndian)
        writer.write(bytes)
      end
      writer.flush
      writer.close
      LibC._exit(0)
    end

    writer.close
  {% else %}
    raise FreeBSD::Capsicum::UnsupportedPlatformError.new
  {% end %}

  pd = FreeBSD::Capsicum::ProcessDescriptor.new(pd_fd, raw_pid.to_i64)

  parent_err : Exception? = nil
  begin
    before_wait.try(&.call)
  rescue ex
    parent_err = ex
  end

  # Read exactly what the child wrote — not gets_to_end, so grandchildren
  # (libcasper service workers, Helper server) holding the write end
  # do not cause the parent to block indefinitely.
  len = reader.read_bytes(UInt32, IO::ByteFormat::BigEndian)
  error_msg = if len > 0
                buf = Bytes.new(len)
                reader.read_fully(buf)
                String.new(buf)
              end
  reader.close
  pd.wait
  pd.close

  raise parent_err if parent_err
  if msg = error_msg
    raise "sandbox child failed:\n#{msg}"
  end
end

# Absolute path to the `crystal` compiler, resolved once at spec load time —
# *before* any test scrubs `ENV` (e.g. privdrop specs), so specs that compile a
# fixture subprocess don't depend on `PATH` still being intact when they run.
CRYSTAL_BIN = Process.find_executable("crystal") || "crystal"

# Extra flags every fixture that calls `FreeBSD::Capsicum.pdfork` (directly,
# via `in_sandbox_child`, or via `FreeBSD::Sandbox.define`) must be built
# with. See the comment on `Process.after_fork_child_callbacks` above: that
# API — and the pdfork/fork machinery built on it — only exists under
# Crystal's single-threaded (`without_mt`) runtime.
CRYSTAL_BUILD_FLAGS = ["-D", "without_mt"]
