# ameba:disable Lint/SpecFilename
require "./spec_helper"
require "../src/freebsd/privsep"
require "../src/freebsd/nvlist"

# A small, deterministic fuzzer for the service interfaces (no corpus files, no
# external tooling): every run is derived from `FUZZ_SEED`, a failure prints the
# seed, the service, the rpc and the payload, and `FUZZ_ITERATIONS` turns the
# default quick pass (a few seconds) into a long soak:
#
#   FUZZ_SEED=7 FUZZ_ITERATIONS=20000 crystal spec -D without_mt spec/services/fuzz_spec.cr
#
# What is fuzzed is `Dispatcher#dispatch(op, payload, fds)`: the one entry point
# between a peer's bytes and a service handler. Its contract (see
# `Privsep::Dispatcher`): return an `Outcome`, or raise `ProtocolError`; never
# anything else, never hang, always close the descriptors it was given.
module Fuzz
  SEED       = ENV["FUZZ_SEED"]?.try(&.to_u64) || 0x5eed_u64
  ITERATIONS = ENV["FUZZ_ITERATIONS"]?.try(&.to_i) || 150
  # FUZZ_TRACE=1 prints every payload before it is dispatched: the last line
  # names the case that killed the process (an abort cannot be caught).
  TRACE = ENV["FUZZ_TRACE"]? == "1"
  # Calls per descriptor count (see `run`).
  WINDOW = 200

  # Where a run may touch the host: `FUZZ_ROOT=1` (a disposable VM) lets the
  # services that act on pf, interfaces and rc scripts run as root.
  def self.allow_root_effects? : Bool
    LibC.getuid != 0 || ENV["FUZZ_ROOT"]? == "1"
  end

  class NvlistError < Exception
  end

  record Param, name : String, type : String
  record Rpc, name : String, params : Array(Param)

  # Hostile and boundary strings: escapes, traversal, injection, limits.
  DICTIONARY = [
    "", " ", "a", "-", "--help", "-rf", ".", "..", "/", "//", "a/b", "../../etc/passwd", "/etc/master.passwd",
    "a\nb", "a\r\nb", "a\tb", "a b", "a\u0001b", "\e[2J", "$(id)", "`id`", "; id", "|id", "&& id", "%s%n%x", "{{7*7}}",
    "'", "\"", "\\", "*", "?", "[", "%00", "é", "日本語", "\u202E", "\xff\xfe\xfd",
    "tank/vm/a", "tank/vm/fuzz", "tank/vm/a@s", "tank/vm/../x", "tank/vm/a@", "@s", "tank", "tank/vmx",
    "fuzz", "fuzz-1", "fuzz-1.x", "vm1", "tap0", "tap1", "bridge0", "lo0", "em0",
    "10.77.0.5", "10.77.0.0/24", "10.77.0.1", "0.0.0.0", "255.255.255.255", "999.1.1.1", "1.2.3", "::1",
    "58:9c:fc:00:00:01", "ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00",
    "lab.example", "a.lab.example.", "a.lab.example IN A 1.2.3.4\nb", "evil.example",
    "1G", "10G", "128M", "-1G", "0G", "99999999999999999999G", "1.5G", "1k", "0x10", "1e9",
    "0", "00", "-1", "65535", "65536", "4294967296", "tcp", "udp", "icmp", "status", "start", "stop", "restart",
    "/etc/rc.conf", "/etc/rc.conf.d/fuzz", "/usr/local/etc/rc.conf.d/../../x", "hostname", "fuzz_enable", "ifconfig_em0",
    "curl", "py311", "nonexistent-pkg", "FreeBSD", "RELEASE", "15.2", "https://127.0.0.1:1/x",
  ]

  def self.hostile_string(rng : Random) : String
    case rng.rand(10)
    when 0..5 then DICTIONARY.sample(rng)
    when 6    then "x" * [1, 15, 16, 17, 31, 32, 63, 64, 100, 255, 256, 257, 1023, 1024, 4095, 4096, 65535, 65536, 70_000].sample(rng)
    when 7    then DICTIONARY.sample(rng) + DICTIONARY.sample(rng)
    when 8    then String.new(Bytes.new(rng.rand(0..40)) { rng.rand(1..255).to_u8 }) # may be invalid UTF-8; a NUL ends it on the wire
    else           DICTIONARY.sample(rng).upcase
    end
  end

  NUMBERS = [0_u64, 1_u64, 2_u64, 7_u64, 8_u64, 255_u64, 256_u64, 1023_u64, 1024_u64, 65535_u64, 65536_u64,
             0x7fff_ffff_u64, 0x8000_0000_u64, 0xffff_ffff_u64, 0x1_0000_0000_u64, 0x7fff_ffff_ffff_ffff_u64,
             0x8000_0000_0000_0000_u64, UInt64::MAX, UInt64::MAX - 1]

  def self.number(rng : Random) : UInt64
    rng.rand(3) == 0 ? rng.rand(UInt64) : NUMBERS.sample(rng)
  end

  def self.binary(rng : Random) : Bytes
    size = rng.rand(10) == 0 ? [0, 1, 4095, 4096, 70_000].sample(rng) : rng.rand(0..64)
    Bytes.new(size) { rng.rand(256).to_u8 }
  end

  # ---- the signature of an API: `Name{rpc a(x : String, y : Array(String)), returns: ...;event ...}` ----

  def self.split_top(text : String, separator : Char) : Array(String)
    parts = [] of String
    depth = 0
    current = String::Builder.new
    text.each_char do |char|
      case char
      when '(', '[', '{' then depth += 1
      when ')', ']', '}' then depth -= 1
      end
      if char == separator && depth == 0
        parts << current.to_s
        current = String::Builder.new
      else
        current << char
      end
    end
    parts << current.to_s
    parts
  end

  # `rpc(name(x : String, y : Array(String)), returns: T, timeout: 5.seconds)` or `rpc(name, returns: T)`.
  def self.rpcs(signature : String) : Array(Rpc)
    body = signature[(signature.index!('{') + 1)...-1]
    split_top(body, ';').compact_map do |statement|
      statement = statement.strip
      next unless statement.starts_with?("rpc(") && statement.ends_with?(')')
      head = split_top(statement[4...-1], ',').first.strip
      if open = head.index('(')
        name = head[0, open].strip
        params = split_top(head[(open + 1)...head.rindex!(')')], ',').compact_map do |declaration|
          pieces = declaration.split(" : ", 2)
          Param.new(pieces[0].strip, pieces[1].strip) if pieces.size == 2
        end
        Rpc.new(name, params)
      else
        Rpc.new(head, [] of Param)
      end
    end
  end

  # ---- payloads ----

  def self.fd_param?(param : Param) : Bool
    param.type.ends_with?("IO::FileDescriptor")
  end

  def self.nilable?(type : String) : Bool
    type.ends_with?('?') || type.includes?("| Nil")
  end

  def self.emit(builder : FreeBSD::NVList::Builder, rng : Random, used : Set(String), key : String, type : String, depth : Int32 = 0) : Nil
    return if rng.rand(14) == 0 || !used.add?(key) # a missing field; a key twice would crash libnv itself (a double free in nvlist_move_nvlist), and real messages never repeat one
    if rng.rand(4) == 0
      emit_any(builder, rng, key, depth)
    elsif nilable?(type) && rng.rand(5) == 0
      builder.null(key)
    else
      base = type.rchop('?')
      case base
      when "String"                  then builder.string(key, hostile_string(rng))
      when "Bool"                    then builder.bool(key, rng.next_bool)
      when "Bytes"                   then builder.binary(key, binary(rng))
      when /\A(U?Int)(8|16|32|64)\z/ then builder.number(key, number(rng))
      when "Array(String)"           then builder.string_array(key, Array.new(rng.rand(1..4)) { hostile_string(rng) })
      when /\AArray\((U?Int)\d+\)\z/ then builder.number_array(key, Array.new(rng.rand(1..4)) { number(rng) })
      else                                emit_any(builder, rng, key, depth)
      end
    end
  end

  # Any value of any type (the receiver decides it is the wrong one), and nested lists.
  def self.emit_any(builder : FreeBSD::NVList::Builder, rng : Random, key : String, depth : Int32, used : Set(String)? = nil) : Nil
    return if used && !used.add?(key)
    case rng.rand(depth >= 3 ? 7 : 9)
    when 0 then builder.string(key, hostile_string(rng))
    when 1 then builder.number(key, number(rng))
    when 2 then builder.bool(key, rng.next_bool)
    when 3 then builder.binary(key, binary(rng))
    when 4 then builder.null(key)
    when 5 then builder.string_array(key, Array.new(rng.rand(1..3)) { hostile_string(rng) })
    when 6 then builder.number_array(key, Array.new(rng.rand(1..3)) { number(rng) })
    else
      builder.nvlist(key) do |nested|
        inner = Set(String).new
        rng.rand(0..4).times do
          emit_any(nested, rng, rng.rand(3) == 0 ? hostile_string(rng) : %w[name value size cpus memory mac tap proto port address host_port].sample(rng), depth + 1, inner)
        end
      end
    end
  end

  def self.pack(builder : FreeBSD::NVList::Builder) : Bytes
    error = LibNv.nvlist_error(builder.to_unsafe)
    raise NvlistError.new("nvlist error #{error}") if error != 0
    size = LibC::SizeT.new(0)
    ptr = LibNv.nvlist_pack(builder.to_unsafe, pointerof(size))
    raise NvlistError.new("nvlist_pack failed") if ptr.null?
    bytes = Bytes.new(ptr.as(UInt8*), size).dup
    LibC.free(ptr)
    bytes
  end

  # A duplicate key (a random extra key hitting a parameter name) makes libnv
  # refuse the list; that is the generator's problem, so it draws again.
  def self.payload(rng : Random, rpc : Rpc) : Bytes
    5.times do
      builder = FreeBSD::NVList::Builder.new
      begin
        used = Set(String).new
        rpc.params.each { |param| emit(builder, rng, used, param.name, param.type) unless fd_param?(param) }
        rng.rand(0..2).times { emit_any(builder, rng, rng.rand(2) == 0 ? hostile_string(rng) : "_#{%w[kind op id].sample(rng)}", 1, used) } if rng.rand(5) == 0
        return pack(builder)
      rescue NvlistError
        next
      ensure
        builder.close
      end
    end
    builder = FreeBSD::NVList::Builder.new
    begin
      pack(builder)
    ensure
      builder.close
    end
  end

  # Byte-level damage to a (mostly valid) packed message.
  def self.mutate(rng : Random, bytes : Bytes) : Bytes
    data = bytes.dup
    rng.rand(1..3).times do
      case rng.rand(7)
      when 0 then data[rng.rand(data.size)] ^= (1_u8 << rng.rand(8)) unless data.empty?
      when 1 then data = data[0, rng.rand(data.size + 1)]
      when 2 then data = data + Bytes.new(rng.rand(1..32)) { rng.rand(256).to_u8 }
      when 3
        unless data.size < 2
          from = rng.rand(data.size - 1)
          chunk = data[from, rng.rand(1..(data.size - from))]
          data = data[0, from] + chunk + data[from..]
        end
      when 4
        if data.size >= 8
          at = rng.rand(data.size - 7)
          8.times { |index| data[at + index] = rng.rand(3) == 0 ? 0_u8 : 0xff_u8 }
        end
      when 5 then data = Bytes.new(rng.rand(0..48)) { rng.rand(256).to_u8 }
      else        data[rng.rand(data.size)] = rng.rand(256).to_u8 unless data.empty?
      end
    end
    data
  end

  # ---- descriptors ----

  # An descriptor of a random kind; the harness keeps nothing: the dispatcher owns it.
  def self.descriptor(rng : Random, scratch : String) : Int32
    case rng.rand(6)
    when 0 then LibC.open("/dev/null", LibC::O_RDONLY)
    when 1 then LibC.open("/dev/null", LibC::O_RDWR)
    when 2 then LibC.open(scratch, LibC::O_RDWR)
    when 3
      fds = StaticArray(Int32, 2).new(0)
      LibC.pipe(fds)
      LibC.close(fds[1])
      fds[0]
    when 4
      fds = StaticArray(Int32, 2).new(0)
      LibC.pipe(fds)
      LibC.close(fds[0])
      fds[1]
    else
      a, b = UNIXSocket.pair
      handle = FreeBSD::Privsep.dup_fd(a.fd)
      a.close
      b.close
      handle
    end
  end

  def self.stable_hash(text : String) : UInt64
    text.each_byte.reduce(0xcbf29ce484222325_u64) { |hash, byte| (hash ^ byte) &* 0x100000001b3_u64 } # FNV-1a
  end

  def self.open_fds : Int32
    (0..2048).count { |fd| LibC.fcntl(fd, LibC::F_GETFD) != -1 }
  end

  # ---- running ----

  record Finding, service : String, op : String, kind : String, detail : String, seed : UInt64, iteration : Int32, payload : String

  # ameba:disable Metrics/CyclomaticComplexity
  def self.run(service : String, signature : String, handler : FreeBSD::Privsep::Dispatcher, iterations : Int32 = ITERATIONS, skip : Array(String) = [] of String,
               cleanup : Proc(Nil)? = nil) : Array(Finding)
    findings = [] of Finding
    seen = Set(String).new
    scratch = File.tempname("fuzz-scratch")
    File.write(scratch, "scratch")
    begin
      rpcs(signature).each do |rpc|
        next if skip.includes?(rpc.name)
        rng = Random.new(SEED ^ stable_hash(rpc.name)) # String#hash is seeded per process: a seed would not reproduce
        wanted = rpc.params.count { |param| fd_param?(param) }
        done = 0
        while done < iterations
          window = {WINDOW, iterations - done}.min
          # Descriptors are counted per window with the collector off: garbage
          # from earlier would close descriptors in the middle of a count, and a
          # descriptor only a finalizer closes is a leak anyway. The collector
          # runs between windows, so a long soak does not exhaust memory.
          GC.collect
          GC.disable
          begin
            warmup = done == 0 && window > 8 ? 4 : 0 # the first calls may open process-global handles (libzfs, libpkg)
            before = open_fds
            window.times do |offset|
              if warmup > 0 && offset == warmup
                cleanup.try(&.call)
                before = open_fds
              end
              iteration = done + offset
              bytes = payload(rng, rpc)
              bytes = mutate(rng, bytes) if rng.rand(5) == 0
              count = rng.rand(8) == 0 ? [0, wanted + 1, 4].sample(rng) : wanted
              fds = Array.new(count) { descriptor(rng, scratch) }
              if TRACE
                STDERR.puts "fuzz #{service}.#{rpc.name} ##{iteration} #{bytes.hexstring}"
                STDERR.flush
              end
              if verdict = dispatch(handler, rpc.name, bytes, fds)
                key = "#{rpc.name}|#{verdict[0]}|#{verdict[1].lines.first? || ""}"
                findings << Finding.new(service, rpc.name, verdict[0], verdict[1], SEED, iteration, bytes.hexstring[0, 240]) if seen.add?(key)
              end
            end
            cleanup.try(&.call) # state a successful call is meant to keep (attached consoles, sessions)
            after = open_fds
            # In a long run the first window is warm-up as well: a handle opened once
            # (libzfs on the first request that reaches it) must not count, while a
            # leak per call shows in every later window.
            if after != before && (done > 0 || iterations <= WINDOW) && seen.add?("#{rpc.name}|fd-leak")
              findings << Finding.new(service, rpc.name, "descriptor leak", "#{after - before} descriptors left open within #{window} calls", SEED, done + window, "")
            end
          ensure
            GC.enable
          end
          done += window
        end
      end
    ensure
      File.delete?(scratch)
    end
    findings
  end

  # nil when the contract held, else {kind, detail}.
  def self.dispatch(handler : FreeBSD::Privsep::Dispatcher, op : String, bytes : Bytes, fds : Array(Int32)) : {String, String}?
    done = Channel({String, String}?).new(1)
    spawn do
      verdict = begin
        outcome = handler.dispatch(op, bytes, fds)
        outcome.fds.each { |handle| LibC.close(handle) }
        nil
      rescue FreeBSD::Privsep::ProtocolError
        nil
      rescue ex
        {"escaped #{ex.class}", "#{ex.message}\n#{ex.backtrace?.try(&.first(4).join("\n"))}"}
      end
      done.send(verdict)
    end
    select
    when verdict = done.receive
      verdict
    when timeout(20.seconds)
      {"hang", "dispatch of #{op} did not return within 20s"}
    end
  end

  def self.report(findings : Array(Finding)) : String
    findings.map do |f|
      "#{f.service}.#{f.op}: #{f.kind}: #{f.detail.lines.first?}\n    reproduce: FUZZ_SEED=#{f.seed} (iteration #{f.iteration}), payload #{f.payload}"
    end.join("\n")
  end
end
