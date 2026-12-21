# FreeBSD::Dummynet

dummynet(4), the traffic shaper and network emulator, as dnctl(8)
configures it. Pipes, queues and schedulers limit bandwidth, add delay and
drop packets at random. pf rules send traffic to them with `dnpipe` and
`dnqueue`, ipfw rules with `pipe` and `queue`.

```crystal
require "freebsd/dummynet"
```

> **Platform:** FreeBSD. On other platforms the shard compiles, and every
> call raises `FreeBSD::Dummynet::UnsupportedPlatformError`. Everything
> except `available?` needs root (in a jail, one with its own vnet). The
> dummynet module must be loaded (`kldload dummynet`, or
> `FreeBSD::Kld.ensure_loaded("dummynet")`). It does not pull in ipfw, so
> loading it filters nothing by itself.

## Pipes

A pipe is a link with a bandwidth (bits per second, 0 for unlimited), a
delay of up to 10 s and a random loss rate, fed by a FIFO queue.

```crystal
FreeBSD::Dummynet.available?  # => true once dummynet.ko is loaded

# dnctl pipe 1 config bw 10Mbit/s delay 40 plr 0.01 queue 50
pipe = FreeBSD::Dummynet.configure_pipe(1, bandwidth: 10_000_000, delay: 40.milliseconds,
  packet_loss: 0.01, queue_size: 50)
pipe.bandwidth    # => 10000000
pipe.delay        # => 00:00:00.040000000
pipe.queue_size   # => QueueSize(value: 50, bytes: false)

FreeBSD::Dummynet.pipes          # dnctl pipe show
FreeBSD::Dummynet.pipe?(1)       # or nil
FreeBSD::Dummynet.delete_pipe(1) # dnctl pipe 1 delete
```

`configure_pipe` creates or replaces the pipe. Settings you leave out go
back to their defaults; they are not kept from the previous settings.
Other options:

- `burst`: bytes sent at full speed after the link was idle.
- `queue_bytes`: the queue size in bytes instead of packets. The kernel
  clamps both sizes to `net.inet.ip.dummynet.pipe_slot_limit` and
  `pipe_byte_limit`.
- `mask`: gives every flow its own queue and link (see below), and
  `buckets` sets the size of their hash table.
- `red`: Random Early Detection instead of tail drop, with `ecn` to mark
  packets instead of dropping them.
- `aqm`: CoDel or PIE instead of tail drop.
- `no_error`: drops are not reported to the sending socket.

## Flows and masks

A mask picks the header fields that tell flows apart. For IPv4 addresses,
ports and the protocol it is a bit mask; for IPv6 addresses it is a prefix
length.

```crystal
# One 1 Mbit/s link per destination host (mask dst-ip 0xffffffff)
FreeBSD::Dummynet.configure_pipe(2, bandwidth: 1_000_000, mask: FreeBSD::Dummynet::Mask.new(dst_ip: 0xffffffff))
FreeBSD::Dummynet::Mask.new(src_ip6: 64, proto: 0xff)
FreeBSD::Dummynet::Mask.all

FreeBSD::Dummynet.pipe(2).flows.each do |flow|
  puts "#{flow.source} -> #{flow.destination}: #{flow.packets} packets, #{flow.drops} drops"
end
```

Each `Flow` has the masked addresses and ports, the protocol, the total
packets and bytes, what is queued now, and the drops.

## Queues and schedulers

A queue (a flowset) sorts packets into flows by its mask. It feeds them
to a scheduler with a weight (WF2Q+, QFQ, RR) or a priority (PRIO). Pipe
N is backed by scheduler N (WF2Q+), so queues can share a pipe's
bandwidth by weight:

```crystal
FreeBSD::Dummynet.configure_pipe(1, bandwidth: 100_000_000)
FreeBSD::Dummynet.configure_queue(10, scheduler: 1, weight: 70) # dnctl queue 10 config pipe 1 weight 70
FreeBSD::Dummynet.configure_queue(11, scheduler: 1, weight: 30,
  mask: FreeBSD::Dummynet::Mask.new(src_ip: 0xffffffff))
FreeBSD::Dummynet.scheduler(1).queues # => [10, 11]
```

Schedulers can also be made on their own. Their types are `:wf2qp` (the
default), `:fifo`, `:qfq`, `:rr`, `:prio`, `:fq_codel` and `:fq_pie`.
`FqCodel` and `FqPie` parameters also set the type.

```crystal
FreeBSD::Dummynet.configure_scheduler(5, type: :qfq, bandwidth: 50_000_000)
FreeBSD::Dummynet.configure_scheduler(6, params: FreeBSD::Dummynet::FqCodel.new(target: 5.milliseconds, quantum: 1514),
  bandwidth: 20_000_000)
FreeBSD::Dummynet.schedulers.map { |s| {s.number, s.type} } # dnctl sched show
FreeBSD::Dummynet.delete_scheduler(5)
```

`schedulers` also lists the schedulers of pipes. `delete_scheduler(n)`
deletes pipe n's scheduler, so it deletes the pipe too.

dnctl's `sched N delete` sends a delete type that the 15.1 kernel rejects
with EINVAL. `delete_scheduler` deletes the scheduler the way
`pipe N delete` does instead.

## Queue management

```crystal
red = FreeBSD::Dummynet::Red.new(0.002, 5, 15, 0.1, gentle: true) # gred 0.002/5/15/0.1
FreeBSD::Dummynet.configure_pipe(3, bandwidth: 10_000_000, red: red, ecn: true)

codel = FreeBSD::Dummynet::Codel.new(target: 5.milliseconds, interval: 100.milliseconds, ecn: true)
FreeBSD::Dummynet.configure_queue(12, scheduler: 3, aqm: codel)
FreeBSD::Dummynet.queue(12).aqm # => Codel(target: 00:00:00.005, …)

FreeBSD::Dummynet::Pie.new(target: 15.milliseconds, ecn: true)
```

Settings left nil use the kernel's defaults. Reading a queue, pipe or
scheduler back returns the values the kernel actually uses.

## pf

```crystal
require "freebsd/pf"

FreeBSD::PF.load(anchor: "shaping") do
  pass :out, on: "em0", proto: :tcp, port: 80, dnpipe: 1        # dnpipe 1
  pass :in, on: "em0", dnqueue: {10, 11}                         # dnqueue(10, 11): replies use queue 11
  ether :pass, :in, on: "bridge0", dnpipe: 2                     # ether pass in on bridge0 dnpipe 2
end
FreeBSD::PF.rules("shaping").first.dummynet # => DummynetTarget(number: 1, reply_number: 0, queue: false)
```

The direction of a state's first packet picks the pipe. Packets in that
direction go through the first number. Replies go through the second, and
with only one number they are not shaped at all.

To throttle a jail, use `FreeBSD::Jail::Handle#throttle`. It sets up a
download and an upload pipe and the pf rules for the jail (see the
[jail README](../jail/README.md#throttling-a-jail)).
[`examples/dummynet/throttle_jail.cr`](../../../examples/dummynet/throttle_jail.cr)
uses it on a VNET jail and measures a transfer in each direction.

## Errors

Every error is a `FreeBSD::Dummynet::Error` with `op` and `errno`.

| Error | When |
| --- | --- |
| `NotLoadedError` | dummynet is not in the kernel (`ENOPROTOOPT`) |
| `PermissionError` | not root, or the securelevel forbids changes |
| `InvalidError` | a bad argument, or the kernel rejected the settings |
| `NotFoundError` | no such pipe, queue or scheduler |
| `SystemError` | any other errno |

## Not covered

- ipfw rules, which select packets for pipes the way pf's `dnpipe` does.
- Delay profiles (`profile`, the empirical extra-delay curves).
- Gilbert-Elliott loss (`plr` with four values).
- The `net.inet.ip.dummynet.*` tunables; read and write them with
  `FreeBSD::Sysctl`.

## Security

Threats considered, the controls in place and the review findings for this module: [THREAT.md](THREAT.md).
