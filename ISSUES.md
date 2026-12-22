## 13. `Services::Zfs` cannot serve a VM manager with snapshots: rollback, promote, deferred destroy, clones of any snapshot

**Context** (15.2.12). fbsd-hv moved every ZFS call out of its engine (which now runs unprivileged) into a root
process. `Services::Zfs` was the first choice, but it cannot carry the operations fbsd-hv's snapshot features need, so
fbsd-hv has its own `zfs` helper for now (`src/fbsd_hv/processes/zfs/zfs.cr` in fbsd-hv: name policy, ~250 lines).

**What is missing** (the README says several are excluded "by design"; the use case below is why they are wanted):

- **`rollback(volume, snapshot)`**, destroying newer snapshots (`zfs rollback -r`): "restore a VM to a snapshot".
  `rollback_blockers` exists, the rollback itself does not.
- **`promote(volume)`**: deleting a VM whose snapshots other VMs were cloned from hands the snapshots over to a clone
  (`zfs promote`), newest first, so the source can be destroyed and the copies keep working.
- **deferred destroy of a snapshot** (`zfs destroy -d`): deleting a snapshot that clones still need; ZFS removes it
  with the last clone. Plus the `defer_destroy` property in the snapshot listing, to hide such snapshots.
- **`clone` from any snapshot of a managed volume**, not only from a template's golden snapshot: "new VM from a
  snapshot of another VM" clones `vm/a@before-upgrade` to `vm/b`.
- **snapshot listing with properties**: name, creation time, `used`, `referenced`, clones, `defer_destroy`
  (`dependents` gives clones only for snapshots that have them; there is no snapshot list at all).
- **`used` of a volume** and **the pool's used/available** for a dashboard.
- **adopting existing datasets**: everything must carry `freebsd.cr:managed=zfs-service`, so datasets created before
  the service (or by `zfs` directly) are refused; an `adopt(name)` for a root-run setup step, or a policy option that
  trusts everything below the prefix, would allow a migration.

**Also seen**: `create_template_from` takes the image as a descriptor, which fits a pipeline (archive helper writes the
decompressed stream into a pipe, the zfs process reads the other end) — this part works as is and fbsd-hv's helper
copies the pattern.

**Suggestion.** Keep the default policy strict, but add `Op::Rollback`, `Op::Promote`, `Op::DeferredDestroy`,
`Op::CloneSnapshot`, `Op::Snapshots`, `Op::Usage` that a policy can enable, with the same name checks and the managed
marker. fbsd-hv would then replace its helper with a policy module (like it does for `release`, `archive`, `seed`,
`rc`, `unbound`).

## 14. A restartable process cannot talk to non-restartable helpers

**Context.** "A restartable process talks to main only (checked when compiling)." fbsd-hv's engine talks to ten helper
processes (zfs, net, vmm, dns, rc, release, archive, guest, serial, seed); now that it runs as its own user, a crash in
it no longer needs to stop the group — the VMs live in the vmm helper — but it cannot be `restart: :on_failure`
while it has those edges.

**What would help.** Edges from a restartable process to processes that are not restarted: on every (re)start the
spawner (or main) creates fresh socket pairs to the declared peers and hands the peer side to them over their
supervision channel, the peer's `serves` handler gets a new edge (`on_edge_closed` for the old one already exists).
Peers would have to accept a new client edge at runtime; a per-edge `Handler` factory (`->(edge) { … }`) already
models one handler per client.

**Workaround in fbsd-hv.** The engine is essential (`restart: :never`); if it dies, the group stops and the rc service
must be restarted.
