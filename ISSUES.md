
## 11. Restarted `restart:` processes stay zombies under the spawner

**Symptom** (15.2.7, FreeBSD 15.2). Kill a restartable process (`pkill -KILL -f 'prog: web'`) three times: main restarts it each time (`process web ended (KILL); restarting in …`), but
every dead one stays as a zombie whose parent is the spawner:

```
13244 S root     fbsd-hv: spawner (fbsd-hv)
24026 Z fbsd_hv  <defunct>
24292 Z fbsd_hv  <defunct>
24674 S fbsd_hv  fbsd-hv: web (fbsd-hv)
```

One zombie per restart, never reaped for the life of the daemon (a crash loop with back-off 1 s..30 s leaves ~120 zombies per hour and fills the process table eventually).

**Cause (to confirm).** The child is `pdfork`ed by the *spawner*, so the spawner is its parent. Main only holds the process descriptor: `reap` does `pd.wait` + `pd.close`, which does not reap a
process whose parent is another live process that never calls `wait`. The spawner closes its own copy of the descriptor right after `sendmsg` (`spawner.cr`, `fds.each { LibC.close }`), so
nobody is left to collect the status. Before 15.2.7 (main forked the child itself) the descriptor close sufficed.

**Fix ideas.** (a) The spawner reaps: after `pdfork` it keeps the pd in a table and `pdwait`/closes it when main reports (or on SIGCHLD), or runs `wait4(-1, WNOHANG)` in its request loop and on a
SIGCHLD handler (`PD_DAEMON` is not wanted: the child must die with main). (b) Create the child with `PD_DAEMON` unset and make main the parent by passing the *spawner's* role to a
double-fork: spawner forks a helper that `pdfork`s and sends the pd, then `_exit`s so the child is reparented to init. Add a spec that restarts a process three times and checks `ps -o stat`
for `Z` below the spawner.

## 12. `bind` limits the listener to accept-only rights, and accepted connections inherit that

**Symptom.** `process :web do bind "listener", host, 80 … run { Kemal … } end`: the listener accepts, then every `read` on the accepted socket fails with `ENOTCAPABLE`
(`truss`: `accept4(8) = 12`, `read(12) ERR#93 'Capabilities insufficient'`); the client sees an empty reply. Capsicum: a descriptor returned by `accept` carries the rights of the listening socket.

**Cause.** `bind` applies `cap_rights_limit` to the listener with the listening rights only (accept, event, …), no `read`/`write`/`recv`/`send`/`shutdown`/`getsockopt`.
This happens with `sandbox false` too.

**Fix.** Include the data-transfer rights in `bind`'s default (`READ WRITE RECV SEND SHUTDOWN GETPEERNAME GETSOCKNAME GETSOCKOPT SETSOCKOPT EVENT FCNTL`) or take `rights:` like `open` does and document that
accepted sockets inherit them; add a spec that connects to a `bind`ed listener, accepts and reads.

**Workaround in fbsd-hv.** `open("listener", TCPServer) { TCPServer.new(host, port) }` (no rights limit).
