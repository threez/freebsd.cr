
## 9. A graph process cannot be restartable, cannot run plain code, and cannot be re-created (what a web front end needs)

fbsd-hv wants its web front end (Kemal, a long-running, request-parsing process) as `process :web` of the same graph as its helpers: one binary, one supervised tree, `user`
and `bind` directives instead of a hand-written privilege drop, and the main process serving its typed API over a graph edge instead of a Unix socket with uid checks.
Today that is not possible, and fbsd-hv runs `fbsd-hvctl web` as an ordinary child with a restart fiber instead. What is missing, in order of importance:

1. **Restartable (non-essential) processes.** Every child is essential: when one edge closes, main logs `main reports peer X gone (EOF); shutting down process group` and
   everything stops. For a front end that parses untrusted requests that is a remote way to power off every VM. Wanted: `process :web, restart: :on_failure, backoff: 1.second..30.seconds`
   (default `:never`, today's behaviour). Main keeps running, the supervisor respawns the child, rejects/queues calls to it meanwhile, and emits an event (`Graph.on_exit`) so the host
   can log it.
2. **Re-creating a child after the runtime is up.** Children are `pdfork`ed before the runtime exists; that is why they work. A respawn happens in a running process, and a fork there
   inherits a half-initialised event loop (kqueue descriptors do not survive fork; we hit exactly that crash with `after_fork_child` when we daemonised after touching `File`).
   Suggested design: **re-exec** instead of fork for respawns: main `pdfork`s and `execve`s `/proc/self/file` (or `Process.executable_path`) with `--privsep-child=web` and the child's
   socketpair ends inherited at known fd numbers; the child's `main_user_code` sees the flag and runs only its own scope (phase 2 + 3) after the graph keeps only its descriptors.
   A fresh process image also gives respawned children fresh ASLR and no leaked state from main, which is a security benefit on its own.
3. **A process that runs code instead of serving an Api.** `process :web` must `serves` something, or nobody can `talks_to` it, and a process that only runs (Kemal's accept loop) has
   to hide in a handler factory (`serves Dummy, with: -> { spawn { Kemal.run }; Handler.new }`). Wanted: `run { … }` (or `main { … }`) as a process directive, executed after
   `bind`/`open`/`user`/`chroot`/`sandbox`, instead of `serve_forever`; `serves` optional. The supervision edge keeps working while it runs.
4. **`talks_to :main` from a child.** The web process calls the engine API; with a restartable web the edge pair must be re-created per respawn and main must serve it with a
   per-edge handler (already possible: `serves Api, with: ->(edge) { … }` and `on_edge_closed`). Document that `talks_to :main` is supported and that a respawned client reconnects
   without the caller handling `PeerGoneError` (or surface it as a retryable error class).
5. **`bind` values from configuration.** The listener address and port come from a config file read at start, not from literals. Confirm (and document with a spec) that
   `bind "listener", Config.load.host, Config.load.port` is evaluated in the child before the `user` drop, with the config readable by root only.
6. Graph children's stdout/stderr: say in the README that they inherit main's, so a daemonised main (entry 10) gets one log for the whole tree.

Entry 8 is the same request seen from the `ps` side.

## 10. `Sandbox.define` should offer `daemonize` (pidfile, log, detach) as a directive

fbsd-hv's rc script used to start the program under `daemon(8)`, which put a supervisor above the graph and made the helpers grandchildren. Detaching from inside needs a hook that runs in
`Crystal.main_user_code` before the graph forks, and it is easy to get wrong:

- `ARGV` and other constants are not initialised that early (reading `ARGV` segfaulted); the raw `argc`/`argv` must be used.
- Anything that starts the event loop before the graph forks (a `File.write` for the pidfile did) breaks every helper: they crash in `after_fork_child` (`pcg32.cr` `new_seed`). The pidfile and
  the log must be written with plain libc calls.
- The parent should only exit after the daemon has written its pidfile, or `service start` races `service status`.

Wanted: `daemonize pidfile: "/var/run/x.pid", log: "/var/log/x.log"` (active only with `--daemonize`, or always), implemented as the outermost `main_user_code` frame the same way phase 0 is, with
those three points handled once. fbsd-hv's version is `src/fbsd_hv/backend/daemonize.cr` (about 70 lines) and can serve as the starting point.
