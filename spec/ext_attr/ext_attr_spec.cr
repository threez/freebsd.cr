require "./spec_helper"

private alias EA = FreeBSD::ExtAttr

# Runs the block; pending when the temporary directory's file system
# keeps no extended attributes.
private def user_attrs(path : String, &)
  EA.set(path, :user, "probe", "1")
  EA.delete(path, :user, "probe")
  yield
rescue EA::NotSupportedError
  pending!("the file system of #{Dir.tempdir} keeps no extended attributes")
end

describe FreeBSD::ExtAttr do
  it "decodes the list format (pure Crystal)" do
    EA.parse_list(Bytes.empty).should eq([] of String)
    EA.parse_list(Bytes[3, 'a'.ord, 'b'.ord, 'c'.ord, 1, 'z'.ord]).should eq(["abc", "z"])
    expect_raises(EA::Error, /truncated/) { EA.parse_list(Bytes[5, 'a'.ord]) }
  end

  it "names the namespaces" do
    EA::Namespace.parse?("user").should eq(EA::Namespace::User)
    EA::Namespace.parse?("system").should eq(EA::Namespace::System)
    EA::Namespace.parse?("empty").should be_nil
    EA::Namespace::User.to_s.should eq("user")
    EA::Namespace::System.to_s.should eq("system")
  end

  it "sets, gets, lists and deletes user attributes" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    with_attr_file do |path|
      user_attrs(path) do
        EA.list(path, :user).should eq([] of String)
        EA.get?(path, :user, "mime").should be_nil
        EA.has?(path, :user, "mime").should be_false

        EA.set(path, :user, "mime", "text/plain").should eq(10)
        EA.set(path, :user, "blob", Bytes[0, 1, 2, 255]).should eq(4)
        EA.get_string(path, :user, "mime").should eq("text/plain")
        EA.get(path, :user, "blob").should eq(Bytes[0, 1, 2, 255])
        EA.has?(path, :user, "mime").should be_true
        EA.list(path, :user).sort.should eq(["blob", "mime"])
        EA.all(path, :user).transform_values(&.size).should eq({"mime" => 10, "blob" => 4})
        EA.list(path, :user).should eq(EA.list(Path[path], :user))

        EA.set(path, :user, "mime", "text/html")
        EA.get_string(path, :user, "mime").should eq("text/html")
        EA.set(path, :user, "empty", "")
        EA.get(path, :user, "empty").should eq(Bytes.empty)

        EA.delete(path, :user, "blob")
        EA.delete?(path, :user, "blob").should be_false
        EA.get_string?(path, :user, "blob").should be_nil
        expect_raises(EA::NoAttributeError, /no such attribute/) { EA.get(path, :user, "blob") }
        expect_raises(EA::NoAttributeError) { EA.delete(path, :user, "blob") }
        EA.list(path, :user).sort.should eq(["empty", "mime"])

        File.read(path).should eq("data") # the content is untouched
      end
    end
  end

  it "handles large values" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    with_attr_file do |path|
      user_attrs(path) do
        value = Bytes.new(4000) { |i| (i % 251).to_u8 }
        EA.set(path, :user, "big", value)
        EA.get(path, :user, "big").should eq(value)
      end
    end
  end

  it "agrees with getextattr(8) and lsextattr(8)" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    with_attr_file do |path|
      user_attrs(path) do
        EA.set(path, :user, "color", "blue")
        extattr_tool("getextattr", ["-q", "user", "color", path]).should eq("blue\n")
        extattr_tool("setextattr", ["user", "shape", "round", path])
        EA.get_string(path, :user, "shape").should start_with("round")
        extattr_tool("lsextattr", ["-q", "user", path]).split.sort!.should eq(EA.list(path, :user).sort!)
      end
    end
  end

  it "works on an open file" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    with_attr_file do |path|
      user_attrs(path) do
        File.open(path, "r+") do |file|
          EA.set(file, :user, "via_fd", "yes")
          EA.get_string(file, :user, "via_fd").should eq("yes")
          EA.list(file, :user).should eq(["via_fd"])
          EA.has?(file, :user, "via_fd").should be_true
          EA.get_string(path, :user, "via_fd").should eq("yes")
          EA.delete(file, :user, "via_fd")
          EA.get?(file, :user, "via_fd").should be_nil
          expect_raises(EA::NoAttributeError) { EA.get(file, :user, "via_fd") }
        end
      end
    end
  end

  it "does not follow symlinks by default, only with follow: true (FS-7)" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    with_attr_file do |path|
      user_attrs(path) do
        link = path + ".link"
        File.symlink(path, link)
        EA.set(path, :user, "on_target", "1")
        EA.get_string(link, :user, "on_target", follow: true).should eq("1")
        # the default does not follow: the link's own attributes (none)
        EA.get?(link, :user, "on_target").should be_nil
        # a write through the link is not redirected to the target
        begin
          EA.set(link, :user, "planted", "x")
        rescue EA::Error
          # UFS refuses attributes on a symlink
        end
        EA.has?(path, :user, "planted").should be_false
        EA.delete?(link, :user, "planted") rescue nil
        EA.set(link, :user, "followed", "y", follow: true)
        EA.get_string(path, :user, "followed").should eq("y")
        EA.delete(path, :user, "followed")
        # a symlink may keep its own attributes (ZFS does, UFS does not)
        begin
          EA.set(link, :user, "on_link", "2")
        rescue EA::Error
          next
        end
        EA.get_string(link, :user, "on_link").should eq("2")
        EA.list(link, :user).should eq(["on_link"])
        EA.list(path, :user).should eq(["on_target"])
        EA.delete(link, :user, "on_link")
      end
    end
  end

  it "raises typed errors" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    expect_raises(EA::NotFoundError) { EA.get("/nonexistent/file", :user, "a") }
    expect_raises(EA::NotFoundError) { EA.set("/nonexistent/file", :user, "a", "b") }
    expect_raises(EA::NotFoundError) { EA.list("/nonexistent/file", :user) }
    error = expect_raises(EA::Error) { EA.delete?("/nonexistent/file", :user, "a") }
    error.errno.should eq(Errno::ENOENT)
    error.op.should eq("extattr_delete_link")
    with_attr_file do |path|
      user_attrs(path) do
        expect_raises(EA::InvalidError) { EA.set(path, :user, "n" * 300, "1") }
        unless EXTATTR_ROOT
          expect_raises(EA::PermissionError) { EA.set(path, :system, "x", "1") }
        end
      end
    end
  end

  {% unless flag?(:freebsd) %}
    it "raises UnsupportedPlatformError off FreeBSD" do
      expect_raises(EA::UnsupportedPlatformError) { EA.list("/", :user) }
    end
  {% end %}
end
