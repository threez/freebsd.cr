# oci: security notes

Part of the library-wide [threat model and review](../../../THREAT.md), which has the threat model, the shared controls (`SafeFS`, `AtomicFile`, fail-closed defaults) and the index of all findings. Usage is in the [README](README.md).

## Summary

6 findings: 5 fixed, 1 partly-fixed.

| ID | Severity | Status | Finding |
|---|---|---|---|
| JAIL-1 | medium | fixed | OCI config.json can grant itself any host privilege (no policy layer) |
| JAIL-2 | medium | partly-fixed | Mount point symlink check can be bypassed (nested mounts, race); README claim is too strong |
| JAIL-3 | medium | fixed | OCI create rollback (and id reuse) destroys a foreign jail, its mounts and its rctl rules |
| JAIL-13 | low | fixed | OCI tmpfs size can wrap to 0 (unlimited); other numeric conversions |
| JAIL-14 | low | fixed | OCI runtime state root: no check of owner or mode of an existing root; unbounded read of config.json |
| JAIL-15 | low | fixed | `Runtime#alive?` fails open when the jail's process list cannot be read |

## Also affected

Findings recorded under another module that touch this one:

- CORE-4 (medium, fixed): `AtomicFile.write_if_changed`: symlink/hardlink/metadata handling, no O_EXCL, no fsync, TOCTOU (see [THREAT.md](../../../THREAT.md))
- CORE-14 (info, not-applicable): `Process.run` sites (pkg, chroot, bhyve): classification note (see [THREAT.md](../../../THREAT.md))
- JAIL-4 (medium, fixed): Cpuset list parsing allocates the whole range before validating it (untrusted `cpu.cpus`) (see [src/freebsd/cpuset/THREAT.md](../cpuset/THREAT.md))
- JAIL-6 (medium, partly-fixed): Jailed process stays in the caller's session with the caller's controlling terminal (TIOCSTI), host groups and environment (see [src/freebsd/jail/THREAT.md](../jail/THREAT.md))
- JAIL-16 (info, accepted): Jail handles by jid are reused across removal (spawn/remove/update by number) (see [src/freebsd/jail/THREAT.md](../jail/THREAT.md))

## Controls already in place

- src/freebsd/oci/runtime.cr:211 state saved with mode 0600 through AtomicFile; runtime.cr:196 lock file 0600; runtime.cr:259-268 mount point creation uses `follow_symlinks: false` and refuses symlink components.
- oci/config.cr:284-291 `validate!`: only oci 1.x is accepted, `process.args` must not be empty, `process.cwd` and mount destinations must be absolute.
- oci/config.cr:261-265 type errors in config.json become `ParseError`. The stdlib JSON pull parser caps nesting at 512 (`max_nesting`, pull_parser.cr:94 of the installed Crystal 1.22.2).
- oci/converter.cr:68,153-158 `ALLOW_NAME` regex restricts `allow.*` permission names (jail param injection).
- oci/converter.cr:127-132 jail sys values (`new`/`inherit`/`disable`) are checked against an allowlist.
- oci/converter.cr:324-336 `clean_path` normalises mount destinations lexically and refuses `..` above the root.
- oci/converter.cr:316-318,305 tmpfs size and mode are validated by regex or octal parse.
- oci/converter.cr:400 `cpu.period == 0` is rejected. Line 430 requires `NAME=value` env entries.
- oci/converter.cr:86,422-426,449 ignored security-relevant settings (readonly root, capabilities, rlimits, noNewPrivileges, hooks) produce warnings. Hooks are never executed, so config.json cannot cause command execution on the host.
- oci/runtime.cr:32,174-178 container id `ID_PATTERN` (no `/`, `.`, leading `-`, and not purely numeric) is checked on every state, lock and path helper (180-191). This blocks path traversal in `<root>/<id>`.
- oci/runtime.cr:52,55,195-196 state root and state dir are created 0700 and the lock file 0600. Operations on one id are serialised with flock.
- oci/runtime.cr:212 state.json is written through `AtomicFile.write_if_changed` with mode 0600.
- oci/runtime.cr:246-268 mount points under the rootfs are created component by component with `lstat`. Symlinks and wrong types are refused (but see JAIL-2).
- oci/runtime.cr:272-273 the container process starts with `clear_env: true`, so the host environment does not leak.
- oci/runtime.cr:287-293 the privilege drop order is umask, `setgroups`, `setgid`, `setuid` last. Each call raises on failure, and the child exits 127 if it fails. The command is resolved after `jail_attach` (inside the jail).
- oci/runtime.cr:311-322 `teardown` attempts every step, keeps the state on failure and raises the first error.

## Findings

### JAIL-1 OCI config.json can grant itself any host privilege (no policy layer)
- Severity: medium (high if the runtime is fed bundles whose config.json is not produced by a trusted engine)
- Status: fixed
- Where: oci/converter.cr:236-240 (bind source), 246-248 with jail/spec.cr:333-336 (`ruleset=0` is unfiltered devfs), 344-351 (devfs include and arbitrary `Devfs::Rule.parse` text, `freebsd.devices`), 107-125,175-193 (`allow.*`, `enforce_statfs`, `vnet`, `jid`, `sysv*`), 166-167,238-241 and oci/runtime.cr:237-241 (parent jail), 208-216 (host interfaces are moved into the container's vnet), 80 (`root.path` may be any directory, including `/`), 86 (read-only root is ignored).
- Class: privilege and sandboxing / parsing untrusted input
- Attacker / precondition: whoever writes the bundle's config.json, when the privileged caller of `Runtime#create` or `OCI.convert` treats it as untrusted.
- Impact: a container can (a) bind-mount any host path read-write, with suid and exec enabled by default (apply_options only adds `nosuid`/`noexec` if the config says so); (b) unhide every device node (`mounts: [{type: devfs, options: [ruleset=0]}]`, or `freebsd.devfs.rules: ["path * unhide"]`), including kmem and disks, which is a trivial jail escape; (c) enable `allow.mount*`, `allow.raw_sockets`, `allow.chflags`, `enforce_statfs=0`; (d) take host interfaces by name into its vnet; (e) use `root.path: "/"` so that mount points are created on the host's real `/`.
- Evidence: converter.cr lines above. None of them is checked against a caller-supplied policy, allowlist or deny list. `ruleset=0` is parsed at 246 and passed to `mount_devfs`, which turns 0 into no ruleset option (spec.cr:335, "ruleset: 0 mounts it unfiltered").
- Fix: add a `Policy` argument to `OCI.convert` / `Runtime.new` (allowed bind-source prefixes, allowed devfs rulesets and unhide patterns, allowed `allow.*`, allowed interfaces, required root prefix) and default to a restrictive one. Default bind mounts to `nosuid`, and refuse ruleset 0 unless the policy allows it. Until then, document that config.json must be trusted engine output.
- Control: New `OCI::Policy` (src/freebsd/oci/policy.cr) and `PolicyError < InvalidConfigError`. `OCI.convert(config, id, bundle, policy = Policy.default)` and `Runtime.new(root, policy = Policy.default)` check every host-reaching setting in converter.cr: `root.path` and bind sources must be below the bundle (realpath, symlinks resolved, `/` refused) or below `root_prefixes`/`bind_sources`; bind mounts are forced `nosuid` (`bind_nosuid`); `allow.*` only from `allow_permissions`; devfs ruleset only from `devfs_rulesets` (default [4]), ruleset 0 only with `unfiltered_devfs: true`, non-numeric `ruleset=` is an error; own devfs rules need `devfs_rules: true`; `freebsd.devices` must match `devices` globs; vnet interfaces must be in `interfaces`; parent jail, fixed jid, `sysv*=inherit` need explicit flags; `enforce_statfs` below `min_enforce_statfs` (2) refused. `Policy.trusted` grants everything and is the explicit opt-in. `Runtime#start` converts again under the same policy.
- Test: spec/oci/policy_spec.cr "FreeBSD::OCI::Policy (JAIL-1)" (accepts a plain container; refuses host privileges by default, 15 attack configs; refuses / and outside roots; resolves symlinks before checking; nosuid default; grants what the policy names; trusted; absolute prefixes).
- Residual risk / behaviour change: BREAKING for callers that feed bundles with bind mounts outside the bundle, `allow.*`, custom devfs rules or devices, host interfaces: they now get PolicyError and must pass a Policy (or `Policy.trusted`). Bind sources are checked at conversion; a symlink swapped in afterwards is not caught (nmount resolves by name). The kernel-side privileges of the allowed values are unchanged. The policy does not cover `freebsd.jail` fields not listed (ip addresses, host.hostname).

### JAIL-2 Mount point symlink check can be bypassed (nested mounts, race); README claim is too strong
- Severity: medium
- Status: partly-fixed
- Where: oci/runtime.cr:246-268 (`prepare_mountpoints`, `prepare_component`), 53-65 (a gap between preparing and mounting), jail/spec.cr:84-92 and 445-455 (the actual `nmount`); README claim at oci/README.md:85-86.
- Class: filesystem (symlink following, TOCTOU)
- Attacker / precondition: someone who can write into a bind-mounted volume or the rootfs between `create` steps, e.g. a previous container with a shared volume, or a local user with write access to a bind source.
- Impact: nmount(2) resolves `fspath` following symlinks and runs as host root, so a mount that was meant to land inside the container root can land on any host directory (for example tmpfs or nullfs over `/etc`).
- Evidence: (1) `prepare_component` checks the underlying rootfs only, before any mount. With mounts `[nullfs /vol -> /data, tmpfs -> /data/sub]` the check for `/data/sub` is made on the rootfs underlay. After `/data` is mounted, `root/data/sub` resolves into `/vol/sub`. If `/vol/sub` is an absolute symlink to `/etc` (planted by an earlier container), the tmpfs is mounted on host `/etc`. (2) Even without nesting, checking (lstat at 260) and using (nmount in `spec.create`, after `resolve_parent`, `define_devfs_rules` etc.) are separate steps, so a directory can be swapped for a symlink in between. I read this; I did not reproduce it. (3) `root` itself is followed (`Dir.exists?` at 247, `File.expand_path` does not resolve).
- Fix: open the root with `O_DIRECTORY|O_NOFOLLOW` and resolve each destination through `openat(..., O_NOFOLLOW)` at mount time (or `realpath` the destination immediately before `nmount` and verify it is below the realpath of root). For mounts below another mount, check against the mounted tree, not the underlay. Mount in sorted order and verify after each mount that `statfs` of the target matches the intended mount. Reword README:85.
- Control: Mount points are created in `Runtime.prepare_mountpoints` (runtime.cr) with `SafeFS.walk(create: true)`/`openat` from a descriptor of the root opened `O_DIRECTORY|O_NOFOLLOW` (a symlink root is refused); no symlink on the way is followed, the leaf is created `O_EXCL|O_NOFOLLOW`. New `Jail::Spec#before_mount` runs a guard right before each nmount: it walks the destination again in the live tree (earlier mounts included, so a nested destination is checked inside the mounted volume, not the underlay) and creates what is missing; a directory swapped for a symlink raises InvalidConfigError and `Spec#create` unmounts what it mounted. README claim reworded (oci/README.md) to say what is and is not guaranteed.
- Test: spec/oci/policy_spec.cr "FreeBSD::OCI::Runtime mount points (JAIL-2)" (creates real dirs; file bind mount; symlink on the way and as leaf; below a file; symlink root; swapped-directory caught by the guard). The nested-mount case and the real nmount need root/mounts and were not run here.
- Residual risk / behaviour change: the final `nmount(2)` still resolves its path by name, so there is a small window between the guard and the mount (not atomic). Needs an attacker who can write into the rootfs or a shared volume concurrently. A nested destination below a read-only volume that lacks the directory now fails at mount time (guard cannot create it).

### JAIL-3 OCI create rollback (and id reuse) destroys a foreign jail, its mounts and its rctl rules
- Severity: medium (low if ids are always engine-generated)
- Status: fixed
- Where: oci/runtime.cr:54-75 (create and its rescue), 311-322 (`teardown`), 63-64 (`state.mounts`, `state.rctl` set before the jail exists)
- Class: authorization (acts on objects it did not create) / privilege
- Attacker / precondition: whoever picks the container id, when a jail with that name already exists that this runtime did not create. The only collision check is `Dir.exists?(state_dir(id))` (line 54).
- Impact: `spec.create` fails (JAIL_CREATE on an existing name), then the rescue block calls `teardown(state)`, which does `Jail.find(state.jail).try &.remove` (kills the other jail and all its processes), unmounts `state.mounts` that are currently mounted (paths of the new root, which may be the other jail's) and `Rctl.remove(Rctl.jail(state.jail))` (every rctl rule for that name, including those of the pre-existing jail). The error shown to the caller is only "already exists".
- Evidence: `state.jail = id` (line 56). `teardown` has no ownership check (that the jail's jid equals the one this create produced; `state.jid` is only set at line 66 after success).
- Fix: in the rescue path only remove a jail if `handle` was actually created in this call (`state.jid != 0` and the jid matches). Check `Jail.find(id)` before doing any work and raise `AlreadyExistsError`. Track "rctl rules added by this call" (the rules returned from `Rctl.add`) and remove exactly those.
- Control: `Runtime#create` refuses with `AlreadyExistsError` when a jail of that name (`Jail.find(id)`) or a state entry (lstat, no follow) exists. On failure the full teardown runs only if `spec.create` returned (a jail created by this call); before that, `Spec#create` already rolls back its own mounts, devfs ruleset and rctl rules, and only the new state dir is removed. `teardown` removes the jail and its rctl rules only if the jail's jid equals the recorded `state.jid` (a jail with the name but another jid, or a state that never got a jid, is left alone); mounts and ruleset are still undone. `start` refuses when the found jail's jid differs from `state.jid`.
- Test: spec/oci/runtime_root_spec.cr "does not touch a foreign jail ... (JAIL-3)" (root only, not run here).
- Residual risk / behaviour change: a jail created by another tool between the check and `spec.create` still makes create fail (JAIL_CREATE) and is then not touched. rctl rules are removed by subject name (not per rule) when the jail is ours.

### JAIL-13 OCI tmpfs size can wrap to 0 (unlimited); other numeric conversions
- Severity: low
- Status: fixed
- Where: oci/converter.cr:320-321 (`match[1].to_u64 << shift`), 401 (`quota.to_u64 * 100`)
- Class: memory safety (unchecked integer conversion)
- Attacker / precondition: config author, who wants to get a limit removed.
- Impact: `<<` on UInt64 silently drops bits, so a size such as `17179869184g` (2^34 GiB) becomes 0, which tmpfs treats as unlimited, instead of being rejected. `*` raises `OverflowError` for a huge cpu quota instead of `InvalidConfigError` (a crash, not a bypass).
- Fix: check `number > (UInt64::MAX >> shift)` before shifting; use checked conversion and convert OverflowError to `InvalidConfigError`.
- Control: converter.cr: tmpfs `size` uses a checked `to_u64?` and `number > UInt64::MAX >> shift` before shifting (InvalidConfigError "too large"); the cpu quota percent is computed in UInt128 and refused above UInt64::MAX.
- Test: spec/oci/policy_spec.cr "FreeBSD::OCI numeric limits (JAIL-4, JAIL-13)".
- Residual risk / behaviour change: none for valid configs.

### JAIL-14 OCI runtime state root: no check of owner or mode of an existing root; unbounded read of config.json
- Severity: low
- Status: fixed
- Where: oci/runtime.cr:37 (`root` is caller supplied), 52 and 195 (`mkdir_p` does not fix modes), 196 (lock file opened by path), 90-91,203-206,50 (`File.read` of config.json and state.json); oci/config.cr:271-275
- Class: filesystem (symlink/ownership), resource exhaustion
- Attacker / precondition: a custom `Runtime.new(root)` located in a directory writable by others, or a bundle whose `config.json` is a FIFO, `/dev/zero` or a huge file (File.read follows symlinks).
- Impact: with a writable root an attacker can pre-create `<id>.lock` as a symlink (the lock is truncated, 0600 mode is only used at creation) and replace state.json, whose `mounts` list is unmounted and whose `jail` name is removed as root by `teardown`. A FIFO or device as config.json blocks or exhausts memory. The default `/var/run/freebsd-oci` is root-only on a normal system.
- Fix: `lstat` the root and require uid 0 and no group/other write; open the lock with `O_NOFOLLOW`; read config.json with a size cap and require a regular file.
- Control: `Runtime#prepare_root` (every operation) refuses a state root that is a symlink, not owned by the effective uid or root, or writable by group/others (`Runtime.check_root_stat!`); the lock file is opened `O_NOFOLLOW` without truncation; state.json is read through `SafeFS.read_file` (regular file, no symlink, at most 1 MiB) and validated (`Runtime.check_state!`: id and jail equal the id, mount paths absolute without `..`); the state dir is removed with `SafeFS.remove_tree`. `Config.from_file` reads through SafeFS: regular file, no symlink, at most 4 MiB (`Config::MAX_SIZE`).
- Test: spec/oci/policy_spec.cr "Config.from_file (JAIL-14)" and "Runtime state root (JAIL-14)".
- Residual risk / behaviour change: a config.json that is a symlink is now refused; a state root that existed with mode 0775 or similar now raises until it is chmod'ed. Directories above the root are not checked.

### JAIL-15 `Runtime#alive?` fails open when the jail's process list cannot be read
- Severity: low
- Status: fixed
- Where: oci/runtime.cr:224-235 (`processes.nil? || ...`, line 233-234), then 104-113 (`LibC.kill(state.pid, number)`), 216-222
- Class: authorization (fails open) / signals
- Attacker / precondition: the recorded pid has exited and been reused while `handle.processes` errors (for example procstat failure); needs a privileged caller anyway.
- Impact: the container is still reported `running` and `kill` sends the signal to the unrelated process that now has that pid. The `waitpid` and `kill(pid, 0)` checks at 228-232 do not prove identity.
- Fix: treat a failure to list processes as "unknown" (raise), and verify the pid belongs to the jail before signalling (`pdkill` on a process descriptor kept from `start` is better, but the descriptor is closed at 279/282).
- Control: `Runtime#alive?` raises `Error` ("cannot tell whether container ... is running") when the jail's process list cannot be read, instead of answering alive; the answer requires the recorded pid to be in the list. `kill` and `state` go through `refreshed`, so no signal is sent on an unknown answer.
- Test: spec/oci/policy_spec.cr "liveness (JAIL-15)" covers only the pid comparison; the error path needs a jail (root).
- Residual risk / behaviour change: `state`/`kill`/`delete` can now raise instead of reporting `running` when procstat fails. A window between the check and `kill(2)` remains (a process descriptor kept from `start` would close it; not done).
