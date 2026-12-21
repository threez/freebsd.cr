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
end
