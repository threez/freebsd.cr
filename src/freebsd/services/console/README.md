# FreeBSD::Services::Console

Capture guest serial consoles in **capability mode**, as a privsep service. The
client hands it the host end of a console (an `nmdm(4)` device, or any
descriptor) and a log file; the service reads what the guest prints
(untrusted bytes) into a ring buffer, copies it to the log, streams it as
events, and can type into the console and log in. It needs no files and no
network. Nothing here touches a path: only descriptors the client passes.

```crystal
require "freebsd/services/console"

policy = FreeBSD::Services::Console::Policy.new(history: 64 * 1024, max_consoles: 1024, max_type: 256)
server = FreeBSD::Services::Console::Server.new(policy)
```

## API

| Command | Arguments | What it does |
| --- | --- | --- |
| `attach` | `name`, `device : IO::FileDescriptor`, `log : IO::FileDescriptor` | Starts capturing; replaces a capture of the same name. The service keeps its own copies of both descriptors |
| `stop` | `name` | Stops reading; the history stays until the next `attach` or `forget` |
| `forget` | `name` | Stops and drops the history; a missing name is not an error |
| `type` | `name`, `text` | Writes the bytes as given (`"\r"` is Enter), at most `max_type` bytes |
| `login` | `name`, `user`, `password` | Only when the last 128 bytes end at a `login:` prompt; types the user, waits up to `login_timeout` (10 s) for `Password:`, types the password |
| `history` | `name` → `Bytes` | The ring buffer, raw (replay it to a viewer) |
| `text` | `name`, `max_chars` → `String` | The history without escape sequences, with `\n` line ends and no runs of blank lines, right-trimmed, the last `max_chars` characters |

Events: `output(name, data)` as data arrives; `closed(name)` when the guest end
goes away (only for the capture that is current under that name, not after
`stop`, `forget` or a replacing `attach`).

Errors (benign): `NotAttached(text)` (no capture, or it is stopped or closed),
`Refused(text)` (a limit, a bad name, or a login that cannot proceed: "no login
prompt: already logged in? press Enter first", "no password prompt after 10s",
"the console closed").

`on_edge_closed` stops every capture (a restarted client attaches again).

The stripper removes CSI, OSC (window titles) and lone ESC sequences and other
control characters except newline, carriage return and tab.

## Received descriptors

privsep closes the descriptors a handler receives when the call returns. A
handler that keeps one must keep **its own copy** (`Privsep.keep_fd(fd)`, a
`dup(2)` with close-on-exec); `Object#dup` of the `IO::FileDescriptor` would
share the descriptor. `attach` does exactly that.

See [THREAT.md](THREAT.md).
