require "./spec_helper"
require "../fuzz_support"

# Fuzzes what a peer's socket delivers to `Wire#receive`: real messages of every
# kind (built by `Wire.build_message`, with random hostile payloads) are damaged
# byte-wise, truncated, extended, followed by too many or too few descriptor
# records, and sent with real descriptors attached. The contract: a `Frame`, `nil`
# (clean end) or a `ProtocolError`; nothing else escapes, nothing hangs, and
# every descriptor that arrived is closed again when the message is refused.
#
#   FUZZ_SEED=3 FUZZ_ITERATIONS=50000 crystal spec -D without_mt spec/privsep/fuzz_wire_spec.cr
private WIRE_RPC = Fuzz::Rpc.new("op", [Fuzz::Param.new("name", "String"), Fuzz::Param.new("size", "UInt64"),
                                        Fuzz::Param.new("data", "Bytes"), Fuzz::Param.new("list", "Array(String)")])

# How the receiver judged the messages: a fuzzer that only ever sees one of
# the two proves nothing.
private module WireTally
  class_property accepted = 0
  class_property refused = 0
end

private def wire_seed(rng : Random) : {Bytes, Int32}
  kind = FreeBSD::Privsep::FrameKind.values.sample(rng)
  nfds = rng.rand(3) == 0 ? rng.rand(1..2) : 0
  names = rng.rand(4) == 0 ? nil : Array.new(nfds) { |index| "fd#{index}" }
  hello = kind.hello? ? FreeBSD::Privsep::Hello.new(Fuzz.hostile_string(rng), Fuzz.number(rng), rng.rand(3).to_u32) : nil
  message = FreeBSD::Privsep::Wire.build_message(kind, rng.rand(0..5).to_u32, Fuzz.hostile_string(rng),
    kind.hello? ? Bytes.empty : Fuzz.payload(rng, WIRE_RPC), nfds, names, hello)
  {message, nfds}
rescue ArgumentError | FreeBSD::Privsep::Error
  {Bytes.empty, 0}
end

# ameba:disable Metrics/CyclomaticComplexity
private def wire_case(rng : Random, scratch : String) : {String, String}?
  message, nfds = wire_seed(rng)
  message = Fuzz.mutate(rng, message) if rng.rand(3) != 0
  a, b = seqpacket_pair
  # the receiving end of the socket has to read what the sender wrote even when
  # the sender is gone: write everything first, then close
  descriptors = [] of Int32
  begin
    send_raw_record(a, message, rng.rand(12) == 0 ? [Fuzz.descriptor(rng, scratch)].tap { |list| descriptors.concat(list) } : [] of Int32)
    # the descriptor records the header announces (or not, or too many)
    records = rng.rand(10) == 0 ? rng.rand(0..3) : nfds
    records.times do
      handle = rng.rand(8) == 0 ? nil : Fuzz.descriptor(rng, scratch)
      descriptors << handle if handle
      send_raw_record(a, Bytes[rng.rand(2).to_u8], handle ? [handle] : [] of Int32)
    end
    send_raw_record(a, Fuzz.binary(rng)) if rng.rand(10) == 0 # trailing junk
  rescue IO::Error
    # the kernel refused the record (too large for the buffer): nothing to receive
  end
  descriptors.each { |handle| LibC.close(handle) } # the sender's copies
  a.close
  verdict = nil
  wire = FreeBSD::Privsep::Wire.new(b, max_frame: 1 << 16, max_fds: 4)
  done = Channel({String, String}?).new(1)
  spawn do
    result = begin
      3.times do
        frame = wire.receive || break
        WireTally.accepted += 1
        frame.close_fds
      end
      nil
    rescue FreeBSD::Privsep::ProtocolError
      WireTally.refused += 1
      nil
    rescue ex
      {"escaped #{ex.class}", ex.message.to_s}
    end
    done.send(result)
  end
  select
  when verdict = done.receive
  when timeout(10.seconds)
    verdict = {"hang", "receive did not return within 10s"}
  end
  b.close
  verdict
end

describe FreeBSD::Privsep::Wire do
  it_on_capsicum "survives damaged, truncated and hostile messages without leaking descriptors" do
    rng = Random.new(Fuzz::SEED)
    scratch = File.tempname("fuzz-wire")
    File.write(scratch, "x")
    findings = [] of String
    seen = Set(String).new
    total = Fuzz::ITERATIONS * 4
    done = 0
    begin
      while done < total
        window = {Fuzz::WINDOW * 2, total - done}.min
        # descriptors are counted per window with the collector off (see `Fuzz.run`)
        GC.collect
        GC.disable
        begin
          before = Fuzz.open_fds
          window.times do |offset|
            if verdict = wire_case(rng, scratch)
              findings << "iteration #{done + offset}: #{verdict[0]}: #{verdict[1].lines.first?}" if seen.add?("#{verdict[0]}|#{verdict[1].lines.first?}")
            end
          end
          leaked = Fuzz.open_fds - before
          findings << "#{leaked} descriptors left open in iterations #{done}..#{done + window} (FUZZ_SEED=#{Fuzz::SEED})" if leaked != 0
        ensure
          GC.enable
        end
        done += window
      end
    ensure
      File.delete?(scratch)
    end
    WireTally.accepted.should be > 50
    WireTally.refused.should be > 50
    fail "#{findings.size} contract violation(s) (FUZZ_SEED=#{Fuzz::SEED}):\n#{findings.join("\n")}" unless findings.empty?
  end
end
