require "./spec_helper"

private alias S = FreeBSD::Sysctl

describe FreeBSD::Sysctl do
  it "reads strings and integers like sysctl -n" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    S.get("kern.ostype").should eq("FreeBSD")
    S.get_string("kern.osrelease").should eq(sysctl_cmd("-n", "kern.osrelease").strip)
    S.get("hw.ncpu").should be_a(Int64)
    S.get_i64("hw.ncpu").should eq(sysctl_cmd("-n", "hw.ncpu").strip.to_i64)
    S.get_u64("kern.ipc.somaxconn").should eq(sysctl_cmd("-n", "kern.ipc.somaxconn").strip.to_u64)
    S.get("kern.ipc.somaxconn").should be_a(UInt64)
    S.get_i64?("no.such.oid").should be_nil
    S.get?("no.such.oid").should be_nil
    S.get_string?("kern.ostype").should eq("FreeBSD")
    S.get_bytes("kern.ostype").should eq("FreeBSD\0".to_slice)
  end

  it "reads integer arrays and structs" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    cp_time = S.get("kern.cp_time")
    cp_time.should be_a(Array(Int64))
    cp_time.as(Array(Int64)).size.should eq(5) # user, nice, system, interrupt, idle

    boottime = S.time("kern.boottime")
    sysctl_cmd("-n", "kern.boottime").should contain("sec = #{boottime.to_unix},")
    boottime.should be < Time.utc
    S.oid("kern.boottime").struct_name.should eq("timeval")
    S.get("kern.boottime").should be_a(Bytes)

    clock = S.clockinfo
    clock.hz.should eq(S.get_i64("kern.hz"))
    clock.tick.should eq(1_000_000 // clock.hz)

    averages = S.loadavg
    shown = sysctl_cmd("-n", "vm.loadavg").scan(/\d+\.\d+/).map(&.[0].to_f)
    shown.size.should eq(3)
    3.times { |index| averages[index].should be_close(shown[index], 0.5) } # both move a little
    expect_raises(S::InvalidError, /not a struct timeval/) { S.time("kern.clockrate") }
  end

  it "describes OIDs" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    oid = S.oid("kern.ipc.somaxconn")
    oid.kind.should eq(S::Kind::UInt)
    oid.format.should eq("IU")
    oid.readable?.should be_true
    oid.writable?.should be_true
    oid.node?.should be_false
    oid.description.should eq(sysctl_cmd("-nd", "kern.ipc.somaxconn").strip)
    oid.mib.should eq(S.mib("kern.ipc.somaxconn"))
    S.oid(oid.mib).name.should eq("kern.ipc.somaxconn")
    oid.value.should eq(S.get("kern.ipc.somaxconn"))

    S.oid("kern.ostype").writable?.should be_false
    S.oid("kern.ostype").kind.string?.should be_true
    S.oid("kern.ipc").node?.should be_true
    S.oid("kern.ipc").value?.should be_nil
    S.exists?("kern.ipc").should be_true
    S.exists?("kern.no_such_thing").should be_false
    S.oid?("kern.no_such_thing").should be_nil
    S.mib("kern").should eq([1])
  end

  it "walks subtrees like sysctl(8)" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    ours = S.list("kern.ipc").map(&.name)
    theirs = sysctl_cmd("-N", "kern.ipc").lines.map(&.strip).reject(&.empty?)
    ours.should_not be_empty
    (ours - theirs).should be_empty
    # sysctl(8) also prints nodes; `each` yields only OIDs with values.
    (theirs - ours).each { |name| S.oid(name).node?.should be_true }
    ours.should contain("kern.ipc.somaxconn") # CTLFLAG_SKIP, shown below a name

    children = S.children("kern.ipc")
    children.should contain("kern.ipc.maxsockbuf")
    children.each(&.count('.').should(eq(2)))
    S.list("kern.ostype").map(&.name).should eq(["kern.ostype"])

    count = 0
    names = Set(String).new
    S.each do |oid|
      count += 1
      names << oid.name if oid.name.starts_with?("kern.ipc.")
    end
    count.should be > 1000
    names.should contain("kern.ipc.maxsockbuf")
    names.should_not contain("kern.ipc.somaxconn") # skipped in the whole tree, like sysctl -a
    S.list("kern.ipc", skip: true).map(&.name).should_not contain("kern.ipc.somaxconn")
  end

  it "reports errors" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    expect_raises(S::NotFoundError, /unknown oid 'no.such.oid'/) { S.get("no.such.oid") }
    expect_raises(S::NotFoundError) { S.oid([1, 999_999]) }
    expect_raises(S::InvalidError, /node/) { S.get("kern.ipc") }
    expect_raises(S::InvalidError, /not an integer/) { S.get_i64("kern.ostype") }
    expect_raises(S::InvalidError, /not a string/) { S.get_string("hw.ncpu") }
    expect_raises(S::InvalidError, /empty/) { S.mib("") }
    expect_raises(S::InvalidError, /NUL/) { S.mib("kern.ostype\0junk") }
    # Checked before anything is written, so no root needed.
    expect_raises(S::InvalidError, /read-only/) { S.set("kern.ostype", "Linux") }
    expect_raises(S::InvalidError, /node/) { S.set("kern.ipc", 1) }
    expect_raises(S::InvalidError, /not a string/) { S.set("kern.ipc.somaxconn", "many") }
    expect_raises(S::InvalidError, /out of range for UInt/) { S.set("kern.ipc.somaxconn", -1) }
    expect_raises(S::InvalidError, /out of range/) { S.set("kern.ipc.somaxconn", 1_i64 << 32) }
    if tunable = S.list("kern").find(&.boot_only?)
      expect_raises(S::InvalidError, /boot-time tunable/) { S.set(tunable.name, 1) }
    end
  end

  it "knows the kinds" do
    S::Kind::Int.width.should eq(4)
    S::Kind::ULong.width.should eq(8)
    S::Kind::U8.range.should eq({0, 255})
    S::Kind::S16.range.should eq({-32768, 32767})
    S::Kind::Int.signed?.should be_true
    S::Kind::U64.signed?.should be_false
    S::Kind::String.integer?.should be_false
    S::Kind::S8.integer?.should be_true
  end

  it "refuses a string with a NUL byte before writing (PF-10)" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    expect_raises(S::InvalidError, /NUL/) { S.set("kern.domainname", "a\0b") }
  end
end
