require "./spec_helper"
require "../../src/freebsd/netgraph"
require "../../src/freebsd/pf"

# Hardening checks (THREAT.md NET-*): hostile input is refused before it
# reaches the kernel. Nothing here needs root.
private WG_TEST_KEY = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

# Writes a config with `mode` into a private temp directory, yields its path.
private def with_wg_conf(mode : Int32, text : String, & : String ->) : Nil
  dir = File.tempname("crwgsec")
  Dir.mkdir(dir, 0o700)
  path = File.join(dir, "wg0.conf")
  begin
    File.write(path, text)
    File.chmod(path, mode)
    yield path
  ensure
    File.delete?(path)
    File.delete?(File.join(dir, "link.conf"))
    Dir.delete(dir)
  end
end

describe "FreeBSD::Net hardening" do
  describe "Netlink.attr_string (NUL bytes)" do
    it "refuses a string with an embedded NUL byte" do
      io = IO::Memory.new
      expect_raises(FreeBSD::Netlink::InvalidError, /NUL/) { FreeBSD::Netlink.attr_string(io, 3, "eth\0evil") }
      io.size.should eq(0)
    end

    it "is an EINVAL Netlink::Error" do
      error = nil
      begin
        FreeBSD::Netlink.attr_string(IO::Memory.new, 3, "a\0b")
      rescue ex : FreeBSD::Netlink::Error
        error = ex
      end
      error.try(&.errno).should eq(Errno::EINVAL)
    end

    it "still encodes a normal string" do
      io = IO::Memory.new
      FreeBSD::Netlink.attr_string(io, 3, "bridge0")
      FreeBSD::Netlink.parse_attrs(io.to_slice).first.string.should eq("bridge0")
    end

    it "surfaces as the library's own InvalidError in Net and PF" do
      expect_raises(FreeBSD::Net::InvalidError) { FreeBSD::Net::RT.attr_string(IO::Memory.new, 3, "x\0y") }
      expect_raises(FreeBSD::PF::InvalidError) { FreeBSD::PF::Netlink.attr_string(IO::Memory.new, 3, "x\0y") }
    end
  end

  describe "IPAddress (NET-6)" do
    it "refuses bytes that do not fit the family" do
      expect_raises(FreeBSD::Net::InvalidError) { FreeBSD::Net::IPAddress.new(FreeBSD::Net::AF_INET6, Bytes.new(4), 128) }
      expect_raises(FreeBSD::Net::InvalidError) { FreeBSD::Net::IPAddress.new(FreeBSD::Net::AF_INET, Bytes.new(16), 32) }
      expect_raises(FreeBSD::Net::InvalidError) { FreeBSD::Net::IPAddress.new(FreeBSD::Net::AF_INET, Bytes.new(4), 33) }
      expect_raises(FreeBSD::Net::InvalidError) { FreeBSD::Net::IPAddress.new(99, Bytes.new(4), 8) }
    end

    it "refuses text with a NUL byte" do
      expect_raises(FreeBSD::Net::InvalidError) { FreeBSD::Net::IPAddress.parse("192.0.2.1\0evil") }
    end

    it "accepts a well formed address" do
      FreeBSD::Net::IPAddress.new(FreeBSD::Net::AF_INET6, Bytes.new(16), 0).prefix.should eq(0)
      FreeBSD::Net::IPAddress.new(FreeBSD::Net::AF_INET, Bytes[192, 0, 2, 1], 24).bytes.size.should eq(4)
    end
  end

  describe "Ovpn cipher none (NET-5)" do
    it "needs allow_none: true" do
      key = FreeBSD::Net::Ovpn::KeyDirection.new(Bytes.empty, Bytes.empty)
      device = FreeBSD::Net::Ovpn::Device.new("ovpn0")
      expect_raises(FreeBSD::Net::InvalidError, /allow_none/) do
        device.new_key(1, 0, "none", key, key)
      end
      expect_raises(FreeBSD::Net::InvalidError, /allow_none/) do
        device.new_key(1, 0, FreeBSD::Net::Ovpn::Cipher::None, key, key)
      end
    end
  end

  describe "WireGuard key files (NET-7)" do
    it "refuses a group or world readable file that holds a key" do
      with_wg_conf(0o644, "[Interface]\nPrivateKey = #{WG_TEST_KEY}\n") do |path|
        expect_raises(FreeBSD::Net::InvalidError, /accessible by group or others/) { FreeBSD::Net::WireGuard::Settings.load(path) }
        FreeBSD::Net::WireGuard::Settings.load(path, check_permissions: false).private_key.should_not be_nil
      end
    end

    it "loads a 0600 file" do
      with_wg_conf(0o600, "[Interface]\nPrivateKey = #{WG_TEST_KEY}\nListenPort = 51820\n") do |path|
        FreeBSD::Net::WireGuard::Settings.load(path).listen_port.should eq(51820)
      end
    end

    it "does not insist on the mode of a file without key material" do
      with_wg_conf(0o644, "[Interface]\nListenPort = 7\n") do |path|
        FreeBSD::Net::WireGuard::Settings.load(path).listen_port.should eq(7)
      end
    end

    it "refuses a symlink" do
      with_wg_conf(0o600, "[Interface]\nPrivateKey = #{WG_TEST_KEY}\n") do |path|
        link = File.join(File.dirname(path), "link.conf")
        File.symlink(path, link)
        expect_raises(FreeBSD::Net::InvalidError, /symlink/) { FreeBSD::Net::WireGuard::Settings.load(link) }
        expect_raises(FreeBSD::Net::InvalidError, /symlink/) { FreeBSD::Net::WireGuard::Settings.load(link, check_permissions: false) }
      end
    end
  end

  describe "netgraph names (NET-9)" do
    it "refuses path syntax in a bridge or interface name" do
      expect_raises(FreeBSD::Netgraph::InvalidError) { FreeBSD::Netgraph::Bridge.find("foo:bar.") }
      expect_raises(FreeBSD::Netgraph::InvalidError) { FreeBSD::Netgraph.ether("em0:hook") }
      expect_raises(FreeBSD::Netgraph::InvalidError) { FreeBSD::Netgraph.ether("") }
    end
  end

  describe "close-on-exec descriptors (NET-1)" do
    it "opens the monitor's netlink socket close-on-exec" do
      pending!("FreeBSD only") unless {{ flag?(:freebsd) }}
      io = FreeBSD::Net::Monitor.open_socket([] of Int32)
      begin
        io.close_on_exec?.should be_true
      ensure
        io.close
      end
    end

    it "copies a data socket close-on-exec" do
      pending!("FreeBSD only") unless {{ flag?(:freebsd) }}
      reader, writer = IO.pipe
      begin
        copy = FreeBSD::Netgraph::DataHook.reader(reader.fd)
        copy.close_on_exec?.should be_true
        copy.close
      ensure
        reader.close
        writer.close
      end
    end
  end
end
