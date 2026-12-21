require "./spec_helper"

# A fake kernel: a datagram socket pair stands in for the netlink socket
# (`Netlink.using`), and a fiber plays the peer. The request is sent on one
# end, the peer answers on the other.
private def netlink_reply(seq : UInt32, type : UInt16, payload : Bytes = Bytes.empty) : Bytes
  io = IO::Memory.new
  io.write_bytes((16 + payload.size).to_u32, IO::ByteFormat::SystemEndian)
  io.write_bytes(type, IO::ByteFormat::SystemEndian)
  io.write_bytes(0_u16, IO::ByteFormat::SystemEndian)
  io.write_bytes(seq, IO::ByteFormat::SystemEndian)
  io.write_bytes(0_u32, IO::ByteFormat::SystemEndian)
  io.write(payload)
  io.to_slice
end

describe "FreeBSD::Netlink request wait (NET-8)" do
  it "lets other fibers run while it waits for the reply" do
    client, peer = UNIXSocket.pair(Socket::Type::DGRAM)
    ticks = 0
    done = false
    spawn do
      until done
        ticks += 1
        sleep 5.milliseconds
      end
    end
    spawn do
      request = peer.receive(512)[0].to_slice
      seq = IO::ByteFormat::SystemEndian.decode(UInt32, request[8, 4])
      sleep 300.milliseconds # a slow kernel
      peer.send(netlink_reply(seq, 99_u16, Bytes[1, 2, 3, 4]))
      peer.send(netlink_reply(seq, FreeBSD::Netlink::NLMSG_DONE.to_u16))
    end
    seen = [] of Bytes
    begin
      FreeBSD::Netlink.using(0, client.fd) do
        FreeBSD::Netlink.transact(0, 1_u16, FreeBSD::Netlink::NLM_F_DUMP, Bytes.empty) do |type, body|
          type.should eq(99_u16)
          seen << body.dup
        end
      end
    ensure
      done = true
      client.close
      peer.close
    end
    seen.should eq([Bytes[1, 2, 3, 4]])
    # The ticker kept running during the 300 ms wait (it would be 1 if the
    # thread had blocked in recv).
    ticks.should be > 5
  end
end
