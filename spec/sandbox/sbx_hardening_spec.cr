require "../spec_helper"

describe "FreeBSD::Sandbox.define hardening" do
  it_on_capsicum "limits an opened file to what its open mode needs, unless rights: false" do
    fixture = File.join(__DIR__, "fixtures", "sbx_open_rights.cr")
    bin = File.tempname("sbx_open_rights", "")
    data = File.tempname("sbx_open_data")
    File.write(data, "payload\n")
    begin
      build = Process.run(CRYSTAL_BIN, ["build", fixture, "-o", bin] + CRYSTAL_BUILD_FLAGS,
        output: Process::Redirect::Inherit, error: Process::Redirect::Inherit)
      build.success?.should be_true

      captured = IO::Memory.new
      status = Process.run(bin, env: {"SBX_FILE" => data}, output: captured,
        error: Process::Redirect::Inherit)
      status.success?.should be_true
      lines = captured.to_s.lines.map(&.strip)

      lines.should contain("ro-read=true")
      lines.should contain("ro-write=false")
      lines.should contain("ro-fchmod=false")
      lines.should contain("ro-fchown=false")
      lines.should contain("ro-ftruncate=false")
      lines.should contain("rw-write=true")
      lines.should contain("rw-fchmod=false")
      lines.should contain("rw-ftruncate=false")
      # Opt-out: the descriptor keeps every right.
      lines.should contain("raw-fchmod=true")
      lines.should contain("raw-ftruncate=true")
      lines.should contain("ro-content=payload")
      lines.should contain("done")
    ensure
      File.delete?(bin)
      File.delete?(data)
    end
  end

  describe "inherited descriptors (SBX-8)" do
    # Builds the fixture and runs it with fds 3, 4 and 5 inherited: the shell
    # opens them without close-on-exec.
    run_inherit_fixture = ->(name : String) {
      fixture = File.join(__DIR__, "fixtures", name)
      bin = File.tempname(name.chomp(".cr"), "")
      data = File.tempname("sbx_inherit_data")
      File.write(data, "payload\n")
      begin
        build = Process.run(CRYSTAL_BIN, ["build", fixture, "-o", bin] + CRYSTAL_BUILD_FLAGS,
          output: Process::Redirect::Inherit, error: Process::Redirect::Inherit)
        build.success?.should be_true
        out_io = IO::Memory.new
        err_io = IO::Memory.new
        status = Process.run("/bin/sh",
          ["-c", "exec \"$0\" 3<\"$SBX_FILE\" 4<\"$SBX_FILE\" 5<\"$SBX_FILE\"", bin],
          env: {"SBX_FILE" => data}, output: out_io, error: err_io)
        status.success?.should be_true, "exit #{status.exit_status}: #{err_io}"
        out_io.to_s.lines.map(&.strip)
      ensure
        File.delete?(bin)
        File.delete?(data)
      end
    }

    it_on_capsicum "closes inherited descriptors by default" do
      lines = run_inherit_fixture.call("sbx_default_sweep.cr")
      lines.should contain("sandboxed=true")
      lines.should contain("fd3=false")
      lines.should contain("fd4=false")
      lines.should contain("fd5=false")
      lines.should contain("data=payload")
      lines.should contain("done")
    end

    it_on_capsicum "keeps inherited descriptors open with close_inherited false" do
      lines = run_inherit_fixture.call("sbx_keep_inherited.cr")
      lines.should contain("sandboxed=true")
      lines.should contain("fd3=true")
      lines.should contain("fd5=true")
      lines.should contain("done")
    end

    it_on_capsicum "closes inherited descriptors with close_inherited, except keep" do
      lines = run_inherit_fixture.call("sbx_close_inherited.cr")
      lines.should contain("sandboxed=true")
      lines.should contain("fd3=false")
      lines.should contain("fd4=true")
      lines.should contain("fd5=false")
      lines.should contain("data=payload")
      lines.should contain("done")
    end
  end
end
