# FreeBSD::Services::CloudInit

A service that builds the NoCloud seed ISO for FreeBSD's `nuageinit(8)` and
re-arms a cloned disk for another first boot, in a process that runs in
Capsicum capability mode and holds no privileges. The client speaks nvlist
records and descriptors only (`Privsep.service`); the service never opens a
path the client names.

```crystal
require "freebsd/services/cloud_init"
```

- `Services::CloudInit::Api`: the declared service; `Api::Client` is the typed client.
- `Services::CloudInit::Server`: the handler (`< Api::Handler`).
- `Services::CloudInit::Records`: the wire form of `MetaData`, `UserData`,
  `NetworkConfig` and `RearmResult` (`Records::UserData.from(data)`, `#to_model`).
- `Services::CloudInit::Iso`: the ISO writer (see "Why its own ISO writer").

## API

| Command | Arguments | Returns |
| --- | --- | --- |
| `build_seed` | `meta : Records::Meta`, `user_data : Records::UserData`, `network : Records::Network?` | `IO::FileDescriptor`: an anonymous in-memory file (`shm_open(SHM_ANON)`) holding the ISO, positioned at 0, rights `read`, `seek` (plus `fcntl`, `fstat`, `event`) |
| `rearm` | `root : IO::FileDescriptor`, `host_keys`, `authorized_keys`, `clean_cache`, `hostid : Bool` | `Records::Rearmed` (what was removed) |

Declared errors (`Api::...`): `Denied(what)` (benign: it does not spend the peer's error budget), `Invalid(reason)`,
`PlaintextPassword(reason)`, `PrivateKey(reason)`, `TooLarge(limit)`,
`Failed(reason)`. Anything else the client sees is `RemoteError("internal error")`.

The records have the fields of the in-process classes (`UserData` has them all:
`users`, `groups`, `write_files`, `chpasswd`, `ntp`, `power_state`, `mounts`,
`network`, ...). Lists and maps are real `Array`/`Hash` fields (`Privsep::Fields`); `mounts` is an `Array(Array(String))`.

```crystal
client = FreeBSD::Services::CloudInit::Api::Client.new(edge)

data = FreeBSD::CloudInit::UserData.new
data.hostname = "vm0"
meta = FreeBSD::CloudInit::MetaData.new("iid-vm0", local_hostname: "vm0")

seed = client.build_seed(
  FreeBSD::Services::CloudInit::Records::Meta.from(meta),
  FreeBSD::Services::CloudInit::Records::UserData.from(data), nil)
File.open("seed.iso", "w") { |file| IO.copy(seed, file) }   # or hand the descriptor to bhyve
seed.close

clone = File.open("/mnt/clone")                              # a directory descriptor
client.rearm(clone, true, true, true, false)
```

## Configuration (`Server.new`)

Everything is off by default; an empty configuration allows nothing.

| Option | Default | Meaning |
| --- | --- | --- |
| `allow_seed` | false | `build_seed` |
| `allow_rearm` | false | `rearm` |
| `allow_hostid` | false | the `hostid` option of `rearm` |
| `allow_plaintext_passwords` | false | clear-text passwords in the seed (`PlaintextPassword` otherwise) |
| `allow_private_keys` | false | private host keys in the seed (`PrivateKey` otherwise) |
| `allow_extra` | false | the free-form `extra` YAML keys (`Denied("extra")` otherwise) |
| `max_image` | 4 MiB | the largest image (`TooLarge`) |

The two opt-ins of `UserData` (`allow_plaintext_passwords`, `allow_private_keys`)
are not fields of the wire record: they are the service's policy, never the
client's choice.

## How to start it

As a sandboxed process of a `Sandbox.define` graph. The handler is built after
`cap_enter` by a factory, so no subclass is needed; the client (usually `main`)
sends the directory descriptor of a clone to `rearm`, so it holds it as a
`directory` with the rights `CloudInit.rearm_rights`:

```crystal
FreeBSD::Sandbox.define do
  talks_to :seed
  directory clone, "/mnt/clone", rights: FreeBSD::Services::CloudInit.rearm_rights, exact_rights: true
  process :seed do
    serves FreeBSD::Services::CloudInit::Api,
      with: -> { FreeBSD::Services::CloudInit::Server.new(allow_seed: true, allow_rearm: true) }
  end
end

seed = FreeBSD::Sandbox.seed # => Api::Client
```

`spec/services/fixtures/cloud_init_graph.cr` is a working program.

As a standalone daemon on a Unix socket (one handler per client, peers checked by
uid):

```crystal
FreeBSD::Privsep::Daemon.run(FreeBSD::Services::CloudInit::Api,
  -> { FreeBSD::Services::CloudInit::Server.new(allow_seed: true).as(FreeBSD::Services::CloudInit::Api::Handler) },
  socket: "/var/run/cloud-init/ci.sock", allow_uids: [0])
client = FreeBSD::Services::CloudInit::Api::Client.connect("/var/run/cloud-init/ci.sock", server_uid: 0)
```

As a standalone process, or in tests, over any `SOCK_SEQPACKET` pair (the
privsep README, "Lower level"):

```crystal
a, b = UNIXSocket.pair(Socket::Type::SEQPACKET)
FreeBSD::Privsep::Edge.new(b, peer: "main", local: "cloud-init", dispatcher: Server.new(allow_seed: true)).start
client = Api::Client.new(FreeBSD::Privsep::Edge.new(a, peer: "cloud-init", local: "main").start)
```

## Confinement

The service runs in **Capsicum capability mode** (`cap_enter`), as an
unprivileged user for `build_seed` and as the user that may remove files of
the clone (root) for `rearm`. It can because everything it does is either
computation or work on descriptors it was handed:

- `build_seed` is pure computation: YAML, an ISO image built in memory
  (`Iso`), `crypt(3)` is not called (hashes arrive ready), and the result goes
  into an anonymous shared memory file (`shm_open(SHM_ANON)` is allowed in
  capability mode, no name in any namespace).
- `rearm` works only through the directory descriptor of the mounted clone
  with `openat`, `unlinkat`, `renameat` (`SafeFS` `*_at`). The server first
  limits its copy of the descriptor to `REARM_RIGHTS` (`lookup`, `read`,
  `fstat`, `seek`, `create`, `write`, `fchmod`, `fsync`, `unlinkat`,
  `renameat` source and target; not `mkdirat`, `symlinkat`, `linkat`,
  `fexecve`, `mmap`, `ftruncate`, `futimes`, `fchflags`, `fchown`, `fcntl`;
  each listed right was verified necessary by removing it). Capsicum makes
  every path lookup beneath that descriptor: `..` and absolute symlinks fail
  with `ENOTCAPABLE`, and `SafeFS` walks with `O_NOFOLLOW`/`O_RESOLVE_BENEATH`
  on top. A hostile symlink tree in the clone cannot reach the host
  (`spec/services_cloud/cloud_init_service_spec.cr`).

Does not run in capability mode: nothing. What fails there: opening any path
(`File.open("/etc/rc.conf")` raises `Not permitted in capability mode`, the
`FreeBSD::CloudInit.rearm("/path")` form fails the same way: use `rearm_at`
or the service).

## Why its own ISO writer

`FreeBSD::CloudInit::Seed#write` uses libarchive's ISO 9660 writer, which
buffers the image in a temporary file it opens by path (`TMPDIR`, `/var/tmp`,
`/tmp`): that fails with `ECAPMODE` after `cap_enter` ("Couldn't create
temporary file"). `Services::CloudInit::Iso` writes the same layout in memory
(primary volume descriptor, both path tables, root directory with Rock Ridge
`RR`/`NM`/`PX`/`TF` and the `ER` record, one extent per file, volume id
`CIDATA`), for the four files a seed has. It is checked by reading the image
back with libarchive (names, contents, modes), by `file(1)`, and against the
files `Seed#files` produces. A root-only mount test with `mount_cd9660` is the
one thing not run in the specs (see `spec/cloud_init/cloud_init_root_spec.cr`
for the libarchive image; the service image is not mounted there).

## Files

- `api.cr` the `Privsep.service` declaration; `server.cr` the handler and `REARM_RIGHTS`.
- `records.cr` the wire records; `iso.cr` the ISO writer.

## Security

Threats, controls and residual risks: [THREAT.md](THREAT.md).
