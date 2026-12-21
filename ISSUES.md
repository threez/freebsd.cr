
## 6. Descriptors received over privsep are opened with `fcntl(O_NONBLOCK)`, which a device refuses

**Symptom.** Passing an open GEOM device (a zvol, `/dev/zvol/pool/vol`) as an `IO::FileDescriptor` argument of an rpc, for example
the archive service's `decompress(input, output, ...)`, fails in the service with `fcntl() failed: Inappropriate ioctl for device` (ENOTTY).
The same happens on the client side with a plain `File.open("/dev/zvol/...", "w")`: Crystal's default tries to make the descriptor non-blocking.

**Cause.** The generated service code does `IO::FileDescriptor.new(handle: fd)` for each received descriptor (`privsep/service.cr:299, 365, 435`).
Without `blocking:` Crystal calls `fcntl(F_SETFL, O_NONBLOCK)` for non-regular files, and a disk device answers ENOTTY.

**Fix.** Create received descriptors with `blocking: true` (the service handlers read and write them synchronously anyway, libarchive does), or probe and fall back.
Add a spec that passes a device or a tty to an rpc.

**Workaround in fbsd-hv.** The engine gives the archive service the write end of a pipe and copies the pipe to the zvol itself
(`File.open(device, "w", blocking: true)`).

## 7. Helper process titles start with a space: `setproctitle("- %s", ...)`

**Symptom.** In `ps`/`htop` every helper of a graph shows as ` fbsd-hv-engine.release` with a leading blank (the title is `<space>name.sub`),
so sorting, `pgrep -f '^name'` and `ps -o command | grep '^name'` miss them.

**Cause.** setproctitle(3): a format that begins with `-` suppresses the program-name prefix, and that `-` itself is consumed.
`"- %s"` therefore leaves the blank after the dash in the title. Used at `privsep/supervisor.cr:92` and `casper/helper.cr:286, 383, 421`.

**Fix.** Use `"-%s"` (no space). Spec: start a helper and read its `ps -o command`; it must equal `<progname>.<sub>`.

**Workaround in fbsd-hv.** None (cosmetic); deploy scripts match with `pgrep -f` and no anchor.

## 8. (Note) The unprivileged front end cannot be a node of the engine's process graph

`fbsd-hv web` has to be its own rc service: it is a different binary with its own lifecycle and must bind port 80 before dropping
privileges, while `Sandbox.define` forks all children of one binary pre-runtime. So `ps` shows two trees (`daemon: fbsd-hv[..]` ->
engine -> helpers, and `daemon: fbsd-hv-web[..]` -> web). That is intended in fbsd-hv, but a graph option to spawn a second, named
binary as a child (`process :web, exec: "/usr/local/sbin/fbsd-hv", args: ["web"]`) would give one supervised tree, one restart unit
and one place for the sandbox directives. Feature request, not a bug.
