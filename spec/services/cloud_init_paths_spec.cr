require "../spec_helper"
require "../privsep/spec_helper"
require "../../src/freebsd/services/cloud_init"
require "file_utils"

private alias PCi = FreeBSD::Services::CloudInit
private alias PCiModel = FreeBSD::CloudInit

private def pci_pair(server : PCi::Server) : PCi::Api::Client
  a, b = seqpacket_pair
  FreeBSD::Privsep::Edge.new(b, peer: "main", local: "cloud-init", dispatcher: server).start
  PCi::Api::Client.new(FreeBSD::Privsep::Edge.new(a, peer: "cloud-init", local: "main").start)
end

private def pci_read_iso(image : Bytes) : Hash(String, String)
  files = {} of String => String
  FreeBSD::Archive::Reader.open(IO::Memory.new(image)) do |archive|
    archive.each_entry do |entry|
      next unless entry.file?
      files[entry.path.lstrip("./")] = archive.gets_to_end
    end
  end
  files
end

private def pci_build(client : PCi::Api::Client, meta : PCiModel::MetaData, data : PCiModel::UserData, network : PCiModel::NetworkConfig? = nil) : Hash(String, String)
  fd = client.build_seed(PCi::Records::Meta.from(meta), PCi::Records::UserData.from(data), network.try { |n| PCi::Records::Network.from(n) })
  memory = IO::Memory.new
  IO.copy(fd, memory)
  fd.close
  pci_read_iso(memory.to_slice)
end

# Strings that would change a YAML document if they were put in it raw.
private HOSTILE = [
  "a\nruncmd:\n  - rm -rf /", "x: y", "- item", "# comment", "a: [", "{a: b}", "!!binary dGVzdA==", "&anchor value",
  "*alias", "---", "...", "\"quoted\"", "'single'", "tab\tin", "multi\nline\n", " leading", "trailing ", "yes", "null", "~",
  "0x1f", "1e3", "a\r\nb", "é x", "%TAG ! tag:x,2000:", "| literal",
]

describe "FreeBSD::Services::CloudInit paths" do
  describe "rights" do
    it "lists the rights a rearm descriptor needs" do
      PCi.rearm_rights.size.should eq(PCi::REARM_RIGHTS.size)
    end
  end

  describe "Records" do
    it "keeps the power state condition, network sections and the rearm result across the wire form" do
      data = PCiModel::UserData.new
      data.power_state = PCiModel::PowerState.new("reboot", "now", "bye", "test -f /x")
      record = PCi::Records::UserData.from(data)
      record.power_state.not_nil!.to_model.condition.should eq("test -f /x")
      data.power_state = PCiModel::PowerState.new("halt", nil, nil, true)
      PCi::Records::UserData.from(data).power_state.not_nil!.to_model.condition.should be_true
      data.power_state = PCiModel::PowerState.new("halt")
      PCi::Records::UserData.from(data).power_state.not_nil!.to_model.condition.should be_nil

      network = PCiModel::NetworkConfig.new
      network.ethernet("vtnet0", dhcp4: true)
      data.network = network
      data.ntp = PCiModel::Ntp.new(["a"], ["b"], true)
      model = PCi::Records::UserData.from(data).to_model
      model.network.not_nil!.ethernets.keys.should eq(["vtnet0"])
      model.ntp.not_nil!.pools.should eq(["b"])

      result = PCiModel::RearmResult.new(true, ["/k"], ["/a"], ["/c"], true)
      back = PCi::Records::Rearmed.from(result).to_model
      back.firstboot.should be_true
      back.hostid.should be_true
      back.host_keys.should eq(["/k"])
      back.authorized_keys.should eq(["/a"])
      back.cache.should eq(["/c"])
    end

    it "does not take non-ASCII digits and letters for a crypt hash" do
      FreeBSD::Crypt.hash?("$6$salt$" + "x" * 20).should be_true
      FreeBSD::Crypt.hash?("$6$rounds=5000$salt$abc").should be_true
      FreeBSD::Crypt.hash?("$\uff16$salt$abc").should be_false
      FreeBSD::Crypt.hash?("$6$s\u00e9$abc").should be_false
      FreeBSD::Crypt.hash?("$6$salt").should be_false
    end

    it "refuses extra text that is not YAML" do
      expect_raises(PCiModel::ValidationError, /not valid YAML/) do
        PCi::Records.extra_from_wire({"k" => "[unterminated"})
      end
    end
  end

  describe "Server" do
    it_on_capsicum "keeps hostile values as plain values in the documents it builds" do
      with_trap_capture do |_traps|
        client = pci_pair(PCi::Server.new(allow_seed: true))
        HOSTILE.each do |text|
          meta = PCiModel::MetaData.new("iid-1", local_hostname: "vm1")
          meta.hostname = text
          data = PCiModel::UserData.new
          data.final_message = text
          data.runcmd << text
          data.packages << text
          data.write_files << PCiModel::WriteFile.new("/etc/motd", text)
          data.ssh_authorized_keys << text
          begin
            files = pci_build(client, meta, data)
          rescue PCi::Api::Invalid
            next # refused outright is as good
          end
          parsed = YAML.parse(files["user-data"].sub("#cloud-config\n", ""))
          parsed.as_h.keys.map(&.as_s).sort!.should eq(["final_message", "packages", "runcmd", "ssh_authorized_keys", "write_files"])
          parsed["final_message"].as_s.should eq(text)
          parsed["runcmd"].as_a.map(&.as_s).should eq([text])
          parsed["packages"].as_a.map(&.as_s).should eq([text])
          parsed["write_files"][0]["content"].as_s.should eq(text)
          meta_parsed = YAML.parse(files["meta-data"])
          meta_parsed.as_h.keys.map(&.as_s).sort!.should eq(["hostname", "instance-id", "local-hostname"])
          meta_parsed["hostname"].as_s.should eq(text)
        end
      end
    end

    it_on_capsicum "refuses a hostile instance id, host name or user name or keeps it a plain value" do
      with_trap_capture do |_traps|
        client = pci_pair(PCi::Server.new(allow_seed: true))
        [{"", "vm1"}, {"iid\nx: y", "vm1"}, {"iid", "vm1\nruncmd: [x]"}, {"iid", "a b"}, {"iid", "-bad"}, {"iid", "x" * 300}].each do |(iid, host)|
          meta = PCiModel::MetaData.new(iid, local_hostname: host)
          data = PCiModel::UserData.new
          data.hostname = host
          begin
            files = pci_build(client, meta, data)
            YAML.parse(files["meta-data"]).as_h.keys.map(&.as_s).sort!.should eq(["instance-id", "local-hostname"])
            YAML.parse(files["meta-data"])["instance-id"].as_s.should eq(iid)
          rescue PCi::Api::Invalid
          end
        end
        data = PCiModel::UserData.new
        ["", "root", "a b", "x\nruncmd: [y]", "../x", "a:b", "x" * 300].each do |name|
          data.users.clear
          data.users << PCiModel::User.new(name)
          begin
            files = pci_build(client, PCiModel::MetaData.new("iid"), data)
            parsed = YAML.parse(files["user-data"].sub("#cloud-config\n", ""))
            parsed.as_h.keys.map(&.as_s).should eq(["users"])
            parsed["users"][0]["name"].as_s.should eq(name)
          rescue PCi::Api::Invalid
          end
        end
      end
    end

    it_on_capsicum "decides on free-form keys in the network sections too" do
      with_trap_capture do |_traps|
        meta = PCiModel::MetaData.new("iid")
        data = PCiModel::UserData.new
        network = PCiModel::NetworkConfig.new
        network.ethernet("vtnet0", dhcp4: true)
        network.ethernets["vtnet0"].extra["custom"] = YAML::Any.new("x")
        strict = pci_pair(PCi::Server.new(allow_seed: true))
        expect_raises(PCi::Api::Denied) { pci_build(strict, meta, data, network) }
        inner = PCiModel::UserData.new
        inner.network = network
        expect_raises(PCi::Api::Denied) { pci_build(strict, meta, inner) }
        clean = PCiModel::NetworkConfig.new
        clean.ethernet("vtnet0", dhcp4: true)
        inner.network = clean
        pci_build(strict, meta, inner, clean).keys.sort!.should eq(["meta-data", "network-config", "user-data"])
        # an extra key in the user data
        extra = PCiModel::UserData.new
        extra.extra["bootcmd_x"] = YAML::Any.new("x")
        expect_raises(PCi::Api::Denied) { pci_build(strict, meta, extra) }
      end
    end

    it_on_capsicum "does not take a descriptor that is not what it says" do
      with_trap_capture do |_traps|
        client = pci_pair(PCi::Server.new(allow_rearm: true))
        dir = File.tempname("ci-paths")
        Dir.mkdir_p(dir)
        begin
          # a plain file and a pipe are not directories
          file = File.open(File.join(dir, "f"), "w+")
          expect_raises(PCi::Api::Invalid) { client.rearm(file, true, true, true, false) }.reason.should match(/not a directory/)
          file.close
          reader, writer = IO.pipe
          expect_raises(PCi::Api::Invalid) { client.rearm(reader, true, true, true, false) }
          reader.close
          writer.close
          # an empty directory: nothing to do is not an error and creates nothing outside
          fd = File.open(dir)
          client.rearm(fd, true, true, true, false).host_keys.should be_empty
          fd.close
        ensure
          FileUtils.rm_rf(dir)
        end
      end
    end

    it_on_capsicum "refuses an image of exactly one byte over the limit and builds one at it" do
      with_trap_capture do |_traps|
        meta = PCiModel::MetaData.new("iid")
        data = PCiModel::UserData.new
        probe = pci_pair(PCi::Server.new(allow_seed: true))
        fd = probe.build_seed(PCi::Records::Meta.from(meta), PCi::Records::UserData.from(data), nil)
        size = fd.info.size.to_u64
        fd.close
        pci_pair(PCi::Server.new(allow_seed: true, max_image: size)).build_seed(PCi::Records::Meta.from(meta), PCi::Records::UserData.from(data), nil).close
        expect_raises(PCi::Api::TooLarge) do
          pci_pair(PCi::Server.new(allow_seed: true, max_image: size - 1)).build_seed(PCi::Records::Meta.from(meta), PCi::Records::UserData.from(data), nil)
        end
      end
    end
  end
end
