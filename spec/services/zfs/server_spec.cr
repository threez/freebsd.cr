require "../../spec_helper"
require "../../privsep/spec_helper"
require "../../../src/freebsd/services/zfs"

private alias ZSvc = FreeBSD::Services::Zfs
private alias ZSvcApi = FreeBSD::Services::Zfs::Api

private def zfs_client(policy : ZSvc::Policy, limits = FreeBSD::Privsep::Limits.new(error_budget: 1000, error_rate: 1000)) : ZSvcApi::Client
  a, b = seqpacket_pair
  FreeBSD::Privsep::Edge.new(b, peer: "main", local: "zfs", limits: limits, dispatcher: ZSvc::Server.new(policy)).start
  ZSvcApi::Client.new(FreeBSD::Privsep::Edge.new(a, peer: "zfs", local: "main", limits: limits).start)
end

private def configured(operations = ZSvc::Policy::ALL_OPERATIONS) : ZSvc::Policy
  ZSvc::Policy.new(prefix: "tank/vm", max_volume_size: "10G", max_datasets: 3, operations: operations)
end

# Every rpc once, with arguments that would be fine for a permissive server.
private def each_rpc(client : ZSvcApi::Client, name : String = "tank/vm/a", &)
  null = File.open("/dev/null")
  begin
    yield "create_template", -> { client.create_template(name, "1G", "golden") }
    yield "create_template_from", -> { client.create_template_from(name, "1G", "golden", null) }
    yield "clone", -> { client.clone("tank/vm/t", name, "") }
    yield "snapshot", -> { client.snapshot(name, "s") }
    yield "rollback_blockers", -> { client.rollback_blockers(name, "s") }
    yield "grow", -> { client.grow(name, "2G") }
    yield "destroy", -> { client.destroy(name) }
    yield "list", -> { client.list("") }
    yield "dependents", -> { client.dependents(name) }
    yield "rollback", -> { client.rollback(name, "s") }
    yield "promote", -> { client.promote(name) }
    yield "destroy_deferred", -> { client.destroy_deferred("#{name}@s") }
    yield "clone_snapshot", -> { client.clone_snapshot("#{name}@s", "tank/vm/b", "") }
    yield "snapshots", -> { client.snapshots(name) }
    yield "usage", -> { client.usage("") }
    yield "exists", -> { client.exists(name) }
    yield "adopt", -> { client.adopt(name) }
  ensure
    null.close
  end
end

describe FreeBSD::Services::Zfs::Server do
  it_on_capsicum "denies every rpc when nothing is configured" do
    with_trap_capture do |traps|
      client = zfs_client(ZSvc::Policy.new)
      count = 0
      each_rpc(client) do |_rpc, call|
        ex = expect_raises(ZSvcApi::Denied) { call.call }
        ex.reason.should eq("unconfigured")
        count += 1
      end
      count.should eq(17)
      traps.none?.should be_true
    end
  end

  it_on_capsicum "denies every rpc without enabled operations (a prefix alone allows nothing)" do
    with_trap_capture do |_traps|
      client = zfs_client(ZSvc::Policy.new(prefix: "tank/vm", max_volume_size: "10G", max_datasets: 3))
      each_rpc(client) do |_rpc, call|
        ex = expect_raises(ZSvcApi::Denied) { call.call }
        ex.reason.should eq("operation")
      end
    end
  end

  it_on_capsicum "denies only the operations that are not enabled" do
    with_trap_capture do |_traps|
      client = zfs_client(configured([ZSvc::Policy::Op::List]))
      expect_raises(ZSvcApi::Denied) { client.destroy("tank/vm/a") }.reason.should eq("operation")
      expect_raises(ZSvcApi::Denied) { client.snapshot("tank/vm/a", "s") }.reason.should eq("operation")
      # list is enabled, so the refusal is about the name, not the operation
      expect_raises(ZSvcApi::Denied) { client.list("tank") }.reason.should eq("prefix")
    end
  end

  it_on_capsicum "denies names outside the prefix and escapes before it touches libzfs" do
    with_trap_capture do |_traps|
      client = zfs_client(configured)
      expect_raises(ZSvcApi::Denied) { client.destroy("tank/other/a") }.reason.should eq("prefix")
      expect_raises(ZSvcApi::Denied) { client.destroy("tank/vm") }.reason.should eq("prefix")
      expect_raises(ZSvcApi::Denied) { client.destroy("tank/vmx/a") }.reason.should eq("prefix")
      expect_raises(ZSvcApi::Denied) { client.destroy("tank/other/a@s") }.reason.should eq("prefix")
      expect_raises(ZSvcApi::Invalid) { client.destroy("tank/vm/../other") }.reason.should eq("name")
      expect_raises(ZSvcApi::Invalid) { client.destroy("tank/vm/a@s@t") }.reason.should eq("snapshot name")
      expect_raises(ZSvcApi::Invalid) { client.destroy("tank/vm/a#bookmark") }.reason.should eq("name")
      expect_raises(ZSvcApi::Invalid) { client.snapshot("tank/vm/a", "x/y") }.reason.should eq("snapshot name")
      expect_raises(ZSvcApi::Denied) { client.clone("tank/other/t", "tank/vm/a", "") }.reason.should eq("prefix")
      expect_raises(ZSvcApi::Denied) { client.clone("tank/vm/t", "tank/other/a", "") }.reason.should eq("prefix")
      expect_raises(ZSvcApi::Denied) { client.list("tank") }.reason.should eq("prefix")
      expect_raises(ZSvcApi::Denied) { client.dependents("tank/other/a") }.reason.should eq("prefix")
      expect_raises(ZSvcApi::Denied) { client.rollback_blockers("tank/other/a", "s") }.reason.should eq("prefix")
      expect_raises(ZSvcApi::Denied) { client.grow("tank/other/a", "1G") }.reason.should eq("prefix")
      expect_raises(ZSvcApi::Denied) { client.create_template("tank/other/a", "1G", "golden") }.reason.should eq("prefix")
    end
  end

  it_on_capsicum "keeps the snapshot operations off unless a policy enables them" do
    with_trap_capture do |_traps|
      # ALL_OPERATIONS is the first release's set and stays that
      client = zfs_client(configured)
      expect_raises(ZSvcApi::Denied) { client.rollback("tank/vm/a", "s") }.reason.should eq("operation")
      expect_raises(ZSvcApi::Denied) { client.adopt("tank/vm/a") }.reason.should eq("operation")
      # SNAPSHOT_OPERATIONS does not include Adopt
      client = zfs_client(configured(ZSvc::Policy::SNAPSHOT_OPERATIONS))
      expect_raises(ZSvcApi::Denied) { client.adopt("tank/vm/a") }.reason.should eq("operation")
      expect_raises(ZSvcApi::Denied) { client.promote("tank/other/a") }.reason.should eq("prefix")
      expect_raises(ZSvcApi::Denied) { client.rollback("tank/other/a", "s") }.reason.should eq("prefix")
      expect_raises(ZSvcApi::Denied) { client.destroy_deferred("tank/other/a@s") }.reason.should eq("prefix")
      expect_raises(ZSvcApi::Denied) { client.clone_snapshot("tank/other/a@s", "tank/vm/b", "") }.reason.should eq("prefix")
      expect_raises(ZSvcApi::Denied) { client.clone_snapshot("tank/vm/a@s", "tank/other/b", "") }.reason.should eq("prefix")
      expect_raises(ZSvcApi::Denied) { client.exists("tank/other/a") }.reason.should eq("operation")
      expect_raises(ZSvcApi::Denied) { client.snapshots("tank/other/a") }.reason.should eq("prefix")
      expect_raises(ZSvcApi::Denied) { client.usage("tank/other") }.reason.should eq("prefix")
      expect_raises(ZSvcApi::Invalid) { client.destroy_deferred("tank/vm/a") }.reason.should eq("snapshot name")
      expect_raises(ZSvcApi::LimitExceeded) { client.clone_snapshot("tank/vm/a@s", "tank/vm/b", "11G") }.limit.should eq("volume_size")
    end
  end

  it_on_capsicum "denies sizes over the limit and refuses bad sizes" do
    with_trap_capture do |_traps|
      client = zfs_client(configured)
      expect_raises(ZSvcApi::LimitExceeded) { client.create_template("tank/vm/a", "11G", "golden") }.limit.should eq("volume_size")
      expect_raises(ZSvcApi::LimitExceeded) { client.clone("tank/vm/t", "tank/vm/a", "11G") }.limit.should eq("volume_size")
      expect_raises(ZSvcApi::LimitExceeded) { client.grow("tank/vm/a", "1T") }.limit.should eq("volume_size")
      expect_raises(ZSvcApi::Invalid) { client.create_template("tank/vm/a", "-1G", "golden") }.reason.should eq("size")
      expect_raises(ZSvcApi::Invalid) { client.grow("tank/vm/a", "0") }.reason.should eq("size")
      expect_raises(ZSvcApi::Invalid) { client.create_template("tank/vm/a", "1G", "") }.reason.should eq("snapshot name")
    end
  end

  it_on_capsicum "refuses an image descriptor that is a directory" do
    with_trap_capture do |_traps|
      client = zfs_client(configured)
      dir = File.open("/")
      begin
        expect_raises(ZSvcApi::Invalid) { client.create_template_from("tank/vm/a", "1G", "golden", dir) }.reason.should eq("image")
      ensure
        dir.close
      end
    end
  end

  it_on_capsicum "does not charge refusals to the error budget, but still cuts off a client that sends malformed requests" do
    with_trap_capture do |traps|
      # Denied is benign: far more than the default error rate allows
      client = zfs_client(ZSvc::Policy.new, FreeBSD::Privsep::Limits.new)
      30.times { expect_raises(ZSvcApi::Denied) { client.destroy("tank/vm/a") } }
      traps.none?.should be_true

      # Invalid is not: this one is cut off
      client = zfs_client(configured, FreeBSD::Privsep::Limits.new)
      invalid = 0
      begin
        30.times do
          client.destroy("tank/vm/..")
        rescue ZSvcApi::Invalid
          invalid += 1
        end
      rescue FreeBSD::Privsep::PeerGoneError
      end
      invalid.should be < 30
      traps.next.reason.should contain("error rate")
    end
  end

  it_on_capsicum "carries lists and maps as typed values" do
    entry = ZSvc::Entry.new("volume", "tank/vm/a", true)
    codec = FreeBSD::Privsep::Codec
    codec.decode(codec.encode(entry), ZSvc::Entry).should eq(entry)
  end
end
