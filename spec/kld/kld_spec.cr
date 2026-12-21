require "./spec_helper"

private alias K = FreeBSD::Kld

describe FreeBSD::Kld do
  it "lists the files kldstat(8) shows" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    files = K.files
    files.first.kernel?.should be_true
    files.first.name.should eq("kernel")
    rows = kldstat_cmd.lines.skip(1).map(&.split)
    files.map { |file| {file.id, file.name} }.should eq(rows.map { |row| {row[0].to_i, row[4]} })
    files.each do |file|
      row = rows.find! { |cols| cols[0].to_i == file.id }
      file.refs.should eq(row[1].to_i)
      file.address.should eq(row[2].lchop("0x").to_u64(16))
      file.size.should eq(row[3].to_u64(16))
      file.to_s.split.should eq(row)
    end
  end

  it "finds files by name and id" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    kernel = K.find("kernel")
    kernel.id.should eq(1)
    kernel.path.should end_with("/kernel")
    K.file(1).should eq(kernel)
    other = K.files.find(&.name.ends_with?(".ko"))
    if other
      K.find(other.name).should eq(other)
      K.find(other.name.rchop(".ko")).should eq(other)
      K.loaded?(other.name.rchop(".ko")).should be_true
    end
    K.find?("no_such_module_xyz").should be_nil
    K.file?(999_999).should be_nil
    expect_raises(K::NotFoundError, /not loaded/) { K.find("no_such_module_xyz") }
    expect_raises(K::NotFoundError) { K.file(999_999) }
  end

  it "lists modules per file and finds built-in ones" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    builtin = K.find("kernel").modules
    builtin.should_not be_empty
    builtin.all? { |mod| mod.file_id == 1 }.should be_true
    verbose = kldstat_cmd(["-v", "-n", "kernel"])
    builtin.first(20).each { |mod| verbose.should match(/^\s+#{mod.id} #{Regex.escape(mod.name)}$/m) }

    all = K.modules
    all.size.should be >= builtin.size
    # if_lo is in every kernel (GENERIC has it built in).
    lo = K.module?("if_lo") || fail("no if_lo module")
    lo.name.should eq("if_lo")
    lo.file.try(&.id).should eq(all.find! { |mod| mod.name == "if_lo" }.file_id)
    K.loaded?("if_lo").should be_true
    K.module?("no_such_module_xyz").should be_nil
    K.loaded?("no_such_module_xyz").should be_false
    expect_raises(K::NotFoundError) { K.module("no_such_module_xyz") }
  end

  it "looks up kernel symbols" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    symbol = K.symbol("kernel_sysctl")
    symbol.address.should be > 0
    symbol.size.should be > 0
    K.symbol("kernel_sysctl", "kernel").should eq(symbol)
    K.symbol("kernel_sysctl", 1).should eq(symbol)
    K.symbol?("no_such_symbol_xyz").should be_nil
    expect_raises(K::NotFoundError) { K.symbol("no_such_symbol_xyz") }
  end

  it "refuses loading and unloading without root" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    pending!("runs as root") if KLD_ROOT
    expect_raises(K::PermissionError, /needs root/) { K.load("if_disc") }
    expect_raises(K::PermissionError) { K.unload("kernel") }
    expect_raises(K::NotFoundError) { K.unload("no_such_module_xyz") }
    # Already available: nothing to load, so no permission needed.
    K.ensure_loaded("if_lo").should be_false
  end

  it "raises UnsupportedPlatformError off FreeBSD" do
    {% if flag?(:freebsd) %}
      pending!("FreeBSD")
    {% else %}
      expect_raises(K::UnsupportedPlatformError) { K.files }
    {% end %}
  end
end

describe "FreeBSD::Kld name hardening (SYS-7, SYS-8)" do
  it "refuses paths, leading dashes and NUL in a module name before calling the kernel" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    ["../../tmp/evil.ko", "/home/u/evil.ko", "a/b", "-x", "", "if_bridge\0/tmp/x.ko"].each do |name|
      expect_raises(FreeBSD::Kld::InvalidError) { K.load(name) }
    end
    expect_raises(FreeBSD::Kld::InvalidError) { K.ensure_loaded("/tmp/evil.ko") }
    expect_raises(FreeBSD::Kld::InvalidError) { K.find?("kernel\0x") }
    expect_raises(FreeBSD::Kld::InvalidError) { K.loaded?("if_lo\0x") }
    expect_raises(FreeBSD::Kld::InvalidError) { K.symbol?("a\0b") }
  end

  it "still accepts a plain name and the explicit path form reaches the kernel" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    K.loaded?("if_lo").should be_true
    # not a file: the kernel, not the validator, rejects it
    expect_raises(FreeBSD::Kld::Error) { K.load("/nonexistent/none.ko", path: true) }
    expect_raises(FreeBSD::Kld::InvalidError) { K.load("bad\0.ko", path: true) }
  end
end
