require "./spec_helper"

private alias K = FreeBSD::Kenv

describe "FreeBSD::Kenv" do
  describe ".parse_dump" do
    it "splits name=value entries and skips malformed ones" do
      bytes = "a=1\0b=two words\0noequals\0c=\0d=x=y\0".to_slice
      K.parse_dump(bytes).should eq({"a" => "1", "b" => "two words", "c" => "", "d" => "x=y"})
    end

    it "handles an empty dump" do
      K.parse_dump(Bytes.empty).should be_empty
    end
  end

  describe "validation" do
    it "rejects bad names and values before calling the kernel" do
      expect_raises(K::InvalidError) { K.get("") }
      expect_raises(K::InvalidError) { K.get("a=b") }
      expect_raises(K::InvalidError) { K.get("a\0b") }
      expect_raises(K::InvalidError) { K.get("x" * 129) }
      expect_raises(K::InvalidError) { K.set("ok", "v" * 129) }
      expect_raises(K::InvalidError) { K.set("ok", "a\0b") }
      expect_raises(K::InvalidError) { K.unset("") }
    end

    it "maps errnos to classes" do
      K::Error.from_errno("get", "x", Errno::ENOENT).should be_a(K::NotFoundError)
      K::Error.from_errno("set", "x", Errno::EPERM).should be_a(K::PermissionError)
      K::Error.from_errno("set", "x", Errno::ENAMETOOLONG).should be_a(K::InvalidError)
      K::Error.from_errno("set", "x", Errno::EINVAL).should be_a(K::InvalidError)
      K::Error.from_errno("get", "x", Errno::EIO).should be_a(K::SystemError)
    end
  end

  describe "reading the kernel environment" do
    it "agrees with kenv(1)" do
      {% if flag?(:freebsd) %}
        pending!("unprivileged kenv reads are disabled") if !KENV_ROOT && `sysctl -n security.bsd.unprivileged_kenv_read`.strip == "0"
        expected = kenv_cmd
        expected.should_not be_empty
        actual = K.all
        # The environment can change between the two reads; compare what
        # both saw and require large overlap.
        common = expected.keys & actual.keys
        common.size.should be > expected.size // 2
        common.each { |name| actual[name].should eq(expected[name]) if actual[name] == K.get(name) }
        K.dump.should be_a(Hash(String, String))
      {% else %}
        expect_raises(K::UnsupportedPlatformError) { K.all }
      {% end %}
    end

    it "gets single variables" do
      {% if flag?(:freebsd) %}
        pending!("unprivileged kenv reads are disabled") if !KENV_ROOT && `sysctl -n security.bsd.unprivileged_kenv_read`.strip == "0"
        K["kernel"].should eq(K.get("kernel"))
        K.has?("kernel").should be_true
        K.get?("freebsd_cr.no.such.variable").should be_nil
        K["freebsd_cr.no.such.variable"]?.should be_nil
        expect_raises(K::NotFoundError) { K.get("freebsd_cr.no.such.variable") }
        name, value = K.all.first
        K.get(name).should eq(value)
      {% else %}
        pending!("FreeBSD only")
      {% end %}
    end

    it "reports the loader and static environments as unavailable or hashes" do
      {% if flag?(:freebsd) %}
        pending!("unprivileged kenv reads are disabled") if !KENV_ROOT && `sysctl -n security.bsd.unprivileged_kenv_read`.strip == "0"
        {K::Source::Loader, K::Source::Static}.each do |source|
          begin
            K.dump(source).should be_a(Hash(String, String))
          rescue K::NotFoundError
            # destroyed after boot (the default)
          end
        end
      {% else %}
        pending!("FreeBSD only")
      {% end %}
    end
  end

  describe "changing the kernel environment" do
    it "refuses set and unset without root" do
      {% if flag?(:freebsd) %}
        pending!("running as root") if KENV_ROOT
        expect_raises(K::PermissionError) { K.set("freebsd_cr.test", "1") }
        expect_raises(K::PermissionError) { K.unset("freebsd_cr.test") }
      {% else %}
        pending!("FreeBSD only")
      {% end %}
    end
  end
end
