require "./spec_helper"

private def visible(dir : String) : Array(String)
  Dir.children(dir).sort
end

# Root-only (CI): rulesets use numbers from 2000 on that nothing else uses,
# and devfs is mounted on fresh temporary directories.
describe "FreeBSD::Devfs (root)" do
  it "defines, lists and deletes rulesets" do
    pending!("requires root") unless DEVFS_ROOT
    with_free_ruleset do |set|
      set.exists?.should be_false
      added = set.add do
        hide
        unhide "null", "zero"
      end
      added.map(&.number).should eq([100, 200, 300])
      set.exists?.should be_true
      FreeBSD::Devfs.rulesets.should contain(set)
      set.rules.map(&.to_s).should eq(["100 hide", "200 path null unhide", "300 path zero unhide"])

      set.delete(200)
      set.rules.map(&.number).should eq([100, 300])
      set.add(FreeBSD::Devfs::Rule.new("random", unhide: true, number: 150)).number.should eq(150)
      set.rules.map(&.number).should eq([100, 150, 300])
      expect_raises(FreeBSD::Devfs::ExistsError) { set.add(FreeBSD::Devfs::Rule.new(hide: true, number: 150)) }

      set.clear
      set.rules.should be_empty
      set.exists?.should be_false
    end
  end

  it "replaces rules all or nothing" do
    pending!("requires root") unless DEVFS_ROOT
    with_free_ruleset do |set|
      set.add { unhide "null" }
      missing = FreeBSD::Devfs.free_number(set.number.to_i + 1)
      expect_raises(FreeBSD::Devfs::NotFoundError) do
        set.replace([FreeBSD::Devfs::Rule.new(hide: true), FreeBSD::Devfs::Rule.including(missing)])
      end
      set.rules.map(&.to_s).should eq(["100 path null unhide"])
      defined = FreeBSD::Devfs.define(set.number) { hide }
      defined.should eq(set)
      set.rules.map(&.to_s).should eq(["100 hide"])
    end
  end

  it "applies rulesets and single rules to a devfs mount" do
    pending!("requires root") unless DEVFS_ROOT
    with_devfs_mount("apply") do |dir|
      visible(dir).should contain("zero")
      with_free_ruleset do |set|
        set.add do
          hide
          unhide "null", "zero"
          rule "null", mode: 0o600
        end
        set.apply(to: dir)
        visible(dir).should eq(["null", "zero"])
        File.info(File.join(dir, "null")).permissions.value.should eq(0o600)

        FreeBSD::Devfs.apply(FreeBSD::Devfs::Rule.new("zero", hide: true), to: dir)
        visible(dir).should eq(["null"])
      end
    end
  end

  it "filters a devfs mounted with a ruleset, and switches rulesets with use" do
    pending!("requires root") unless DEVFS_ROOT
    with_free_ruleset do |set|
      set.add do
        hide
        unhide "null"
      end
      dir = File.join(Dir.tempdir, "crspec_devfs_ruleset_#{Process.pid}")
      Dir.mkdir_p(dir)
      begin
        FreeBSD::Mount.devfs(dir, ruleset: set.number.to_i)
        visible(dir).should eq(["null"])
        with_free_ruleset do |other|
          other.add do
            hide
            unhide "zero"
          end
          other.use(on: dir)
          other.apply(to: dir)
          visible(dir).should contain("zero")
        end
      ensure
        FreeBSD::Mount.unmount(dir, force: true) rescue nil
        Dir.delete(dir) rescue nil
      end
    end
  end

  it "reads the system's devfs.rules and loads a file" do
    pending!("requires root") unless DEVFS_ROOT
    defaults = FreeBSD::Devfs.read_conf
    jail = defaults.find { |definition| definition.name == "devfsrules_jail" }
    jail.should_not be_nil
    jail.try(&.number).should eq(4)

    number = FreeBSD::Devfs.free_number(2000)
    path = File.tempname("devfs", ".rules")
    begin
      File.write(path, "[crspec_load=#{number}]\nadd hide\nadd path null unhide\n")
      loaded = FreeBSD::Devfs.load_conf([path])
      loaded.map(&.number).should eq([number])
      FreeBSD::Devfs.ruleset(number).rules.map(&.to_s).should eq(["100 hide", "200 path null unhide"])
    ensure
      File.delete?(path)
      FreeBSD::Devfs.ruleset(number).clear rescue nil
    end
  end
end

describe "FreeBSD::Jail with devfs rules (root)" do
  it "defines the jail's ruleset, mounts devfs with it and deletes it with the jail" do
    pending!("requires root") unless DEVFS_ROOT
    dir = File.join(Dir.tempdir, "crspec_devfs_jail_#{Process.pid}")
    Dir.mkdir_p(File.join(dir, "dev"))
    dir = File.realpath(dir)
    begin
      spec = FreeBSD::Jail.spec("crspec_devfs_#{Process.pid}") do
        path "/"
        ip4 :disable
        devfs_rules do
          hide
          unhide "null", "zero"
        end
        mount_devfs File.join(dir, "dev")
      end
      number = nil
      FreeBSD::Jail.with(spec) do |jail|
        number = spec.devfs_rules_number
        number.should_not be_nil
        jail["devfs_ruleset"].should eq(number.to_s)
        FreeBSD::Devfs.ruleset(number.not_nil!).rules.size.should eq(3)
        output = IO::Memory.new
        jail.run("/bin/ls", [File.join(dir, "dev")], output: output).success?.should be_true
        output.to_s.split.sort!.should eq(["null", "zero"])
      end
      FreeBSD::Mount.mounted?(File.join(dir, "dev")).should be_false
      FreeBSD::Devfs.ruleset(number.not_nil!).exists?.should be_false
      spec.devfs_rules_number.should be_nil # picked again next time
    ensure
      FreeBSD::Mount.unmount(File.join(dir, "dev"), force: true) rescue nil
      FileUtils.rm_rf(dir)
    end
  end
end
