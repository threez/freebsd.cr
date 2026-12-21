require "./spec_helper"

private alias U = FreeBSD::Unbound

STATUS_REPLY = [
  "version: 1.26.2",
  "verbosity: 1",
  "threads: 1",
  "modules: 2 [ validator iterator ]",
  "uptime: 42 seconds",
  "options: control(ssl)",
  "unbound (pid 1234) is running...",
  "",
].join('\n')

describe "FreeBSD::Unbound::Control (fake server)" do
  it "parses status" do
    with_fake_unbound(->(_c : String, _d : Array(String)) { STATUS_REPLY }) do |fake|
      status = U::Control.new(fake.path).status
      status.running?.should be_true
      status.pid.should eq(1234)
      status.version.should eq("1.26.2")
      status.fields["uptime"].should eq("42 seconds")
      fake.requests.should eq([{"UBCT1 status", [] of String}])
    end
  end

  it "sends single commands in the UBCT1 framing" do
    with_fake_unbound do |fake|
      control = U::Control.new(fake.path)
      control.local_data(U::Record.a("web.lab.example", "10.0.0.5"))
      control.local_data("x.lab.example. 60 IN A 10.0.0.6")
      control.local_data_remove("web.lab.example")
      control.local_zone("lab.example", U::ZoneType::TypeTransparent)
      control.local_zone_remove("lab.example")
      control.reload
      control.flush("lab.example")
      fake.requests.map(&.first).should eq([
        "UBCT1 local_data web.lab.example. 3600 IN A 10.0.0.5",
        "UBCT1 local_data x.lab.example. 60 IN A 10.0.0.6",
        "UBCT1 local_data_remove web.lab.example.",
        "UBCT1 local_zone lab.example. type_transparent",
        "UBCT1 local_zone_remove lab.example.",
        "UBCT1 reload",
        "UBCT1 flush lab.example.",
      ])
    end
  end

  it "sends bulk data and ends it with EOT" do
    with_fake_unbound(->(_c : String, _d : Array(String)) { "added 2 datas\n" }) do |fake|
      control = U::Control.new(fake.path)
      control.local_datas([U::Record.a("a.lab.example", "10.0.0.1"), U::Record.a("b.lab.example", "10.0.0.2")])
      control.local_datas_remove(["a.lab.example", "b.lab.example"])
      fake.requests.should eq([
        {"UBCT1 local_datas", ["a.lab.example. 3600 IN A 10.0.0.1", "b.lab.example. 3600 IN A 10.0.0.2"]},
        {"UBCT1 local_datas_remove", ["a.lab.example.", "b.lab.example."]},
      ])
    end
  end

  it "lists local data and zones" do
    handler = ->(command : String, _d : Array(String)) do
      case command
      when "UBCT1 list_local_data"  then "a.lab.example. 3600 IN A 10.0.0.1\nb.lab.example. 60 IN TXT \"x y\"\n"
      when "UBCT1 list_local_zones" then "lab.example. static\n10.in-addr.arpa. nodefault\n"
      else                               "error unknown command '#{command}'\n"
      end
    end
    with_fake_unbound(handler) do |fake|
      control = U::Control.new(fake.path)
      control.list_local_data.should eq([U::Record.a("a.lab.example", "10.0.0.1"), U::Record.new("b.lab.example", 60, "TXT", %("x y"))])
      control.list_local_zones.should eq([{"lab.example.", U::ZoneType::Static}, {"10.in-addr.arpa.", U::ZoneType::NoDefault}])
    end
  end

  it "raises CommandError on error replies" do
    with_fake_unbound(->(_c : String, _d : Array(String)) { "error unknown command 'bogus'\n" }) do |fake|
      error = expect_raises(U::CommandError, /unknown command/) { U::Control.new(fake.path).command("bogus") }
      error.command.should eq("bogus")
      error.response.should eq("error unknown command 'bogus'")
    end
  end

  it "applies and removes a zone" do
    with_fake_unbound do |fake|
      control = U::Control.new(fake.path)
      zone = U::Zone.new("lab.example")
      zone << U::Record.a("web.lab.example", "10.0.0.5")
      zone.apply(control)
      zone.unapply(control)
      fake.requests.should eq([
        {"UBCT1 local_zone lab.example. static", [] of String},
        {"UBCT1 local_datas", ["web.lab.example. 3600 IN A 10.0.0.5"]},
        {"UBCT1 local_zone_remove lab.example.", [] of String},
      ])
    end
  end

  it "refuses injected newlines" do
    with_fake_unbound do |fake|
      control = U::Control.new(fake.path)
      expect_raises(U::InvalidError) { control.command("status\nreload") }
      expect_raises(U::InvalidError) { control.command("local_datas", ["a\n"]) }
      fake.requests.should be_empty
    end
  end

  it "raises ConnectionError when nothing listens" do
    path = File.join(Dir.tempdir, "crunbound-none-#{Process.pid}.ctl")
    expect_raises(U::ConnectionError, /cannot reach unbound/) { U::Control.new(path).status }
    expect_raises(U::ConnectionError) { U::Control.new("127.0.0.1@1", 1.second, insecure: true).status }
    # A TCP control address without TLS is refused before any connection.
    expect_raises(U::InvalidError, /TLS context/) { U::Control.new("127.0.0.1@1", 1.second).status }
    expect_raises(U::InvalidError) { U::Control.new("nonsense").status }
  end
end
