require "./spec_helper"

describe "FreeBSD::Netgraph.parse" do
  it "parses ngctl's text form into hashes, arrays and strings" do
    value = FreeBSD::Netgraph.parse(%({ n=2 filter=[ { hook="vlan10" vid=10 pcp=0 } { hook="a \\"b\\"" vid=20 } ] }))
    value.should eq({
      "n"      => "2",
      "filter" => [{"hook" => "vlan10", "vid" => "10", "pcp" => "0"}, {"hook" => %(a "b"), "vid" => "20"}],
    })
    FreeBSD::Netgraph.parse("42").should eq("42")
    FreeBSD::Netgraph.parse("").should eq("")
    FreeBSD::Netgraph.parse(%([ 2=7 ])).should eq(["", "", "7"])
  end

  it "quotes strings for text messages" do
    FreeBSD::Netgraph.quote(%(a "b" \\ c)).should eq(%("a \\"b\\" \\\\ c"))
  end
end

describe FreeBSD::Netgraph::KSocket do
  it "formats and parses ksocket addresses" do
    FreeBSD::Netgraph::KSocket.sockaddr("127.0.0.1", 53).should eq("inet/127.0.0.1:53")
    FreeBSD::Netgraph::KSocket.sockaddr("::1", 53).should eq("inet6/[::1]:53")
    FreeBSD::Netgraph::KSocket.parse_sockaddr("inet/127.0.0.1:5353").should eq({"127.0.0.1", 5353_u16})
    FreeBSD::Netgraph::KSocket.parse_sockaddr("inet6/[::1]:53").should eq({"::1", 53_u16})
    FreeBSD::Netgraph::KSocket.hook_name(:inet, :dgram, :udp).should eq("inet/dgram/udp")
    expect_raises(FreeBSD::Netgraph::InvalidError) { FreeBSD::Netgraph::KSocket.hook_name(:ipx, :dgram, :udp) }
    expect_raises(FreeBSD::Netgraph::InvalidError) { FreeBSD::Netgraph::KSocket.sockaddr("nope", 1) }
  end
end
