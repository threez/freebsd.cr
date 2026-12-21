# FreeBSD::RC

rc.conf and rc services, replacing `sysrc(8)` and `service(8)` in
provisioning code.

```crystal
require "freebsd/rc"
```

> **Platform:** parsing and writing rc.conf files work anywhere; running
> rc scripts needs FreeBSD. Editing files under a jail or disk root needs
> write access to it; running services needs root.

## rc.conf: `RC::Conf`

```crystal
Conf = FreeBSD::RC::Conf

Conf.set("sshd_enable", "YES")   # => true (file changed)
Conf.set("sshd_enable", "YES")   # => false (already so: file untouched)
Conf.get("sshd_enable")          # => "YES" (this file only)
Conf.delete("sshd_enable")       # => true

Conf.set("ifconfig_em0", "inet 10.0.0.2/24", root: "/jails/web")   # /jails/web/etc/rc.conf
Conf.set("unbound_flags", "-v", service: "unbound")                # /etc/rc.conf.d/unbound
Conf.set("a", "1", file: "/etc/rc.conf.local")

Conf.lookup("sshd_enable")             # defaults + rc.conf + rc.conf.local
Conf.enabled?("unbound", root: "/jails/web")  # unbound_enable, incl. rc.conf.d
Conf.load(root: "/mnt", service: "x")  # Hash of all effective variables
```

- `set` returns whether the file changed. The value is compared with
  the effective one in that file first, so an identical file is never
  rewritten. The write goes through `FreeBSD::AtomicFile` (temporary file
  plus rename), keeps the mode and owner of an existing file, and creates
  missing files (mode 0644) and `rc.conf.d`.
- An existing assignment is replaced in place; a new one is appended.
  Comments and unrelated lines are kept byte for byte. Several (or `+=`)
  assignments of the same variable collapse into one.
- Quoting is sysrc's: `name="value"` with `\`, `"`, `$` and backticks
  backslash-escaped. `get` unescapes the same way and also reads single
  quotes, bare words, `export`, `+=` and quoted values over several lines.
- **Nothing is evaluated.** Only lines that are a plain assignment
  followed by nothing or a comment are read; `$(...)`, `$var`, `if`
  blocks, `a=1 b=2` and `cmd && x=1` are ignored (never run, never
  expanded). Writing never removes such lines either.
- `root:` is a prefix for every path, for jails (`Jail::Handle#path`) and
  mounted guest disks. Below a `root:` other than `/` the files are
  reached with `openat(2)` and no symlink is followed (`SafeFS`): a link
  anywhere in the path, or as the file itself, raises
  `SafeFS::SymlinkError`, and `..` in `file:` raises `InvalidNameError`,
  so an untrusted guest tree cannot redirect an edit to a host file.
  On the host (`root: "/"`) a symlinked `/etc/rc.conf` is resolved once.
  Files above 4 MiB are refused.
- `lookup`/`load`/`enabled?` follow rc.subr: `/etc/defaults/rc.conf`, the
  files in `rc_conf_files` (re-read when redefined), then for a service
  `rc.conf.d/<service>` (file or directory) in `/etc` and in each
  `local_startup` directory. Enabled means `YES`, `TRUE`, `ON` or `1`,
  any case. The variable is `<service>_enable` with `-` and `.` turned
  into `_`.

## Services: `RC::Service`

```crystal
cron = FreeBSD::RC::Service.new("cron")
cron.exists?                  # script in /etc/rc.d or local_startup
cron.script                   # => "/etc/rc.d/cron"
cron.enabled?                 # rcvar from the script, rc.conf, rc.conf.d
cron.running?                 # onestatus: 0 true, 1 false, else raises
cron.start                    # Result(exit_status, output)
cron.restart(force: !cron.enabled?)   # onerestart when disabled
cron.onestart                 # same as start(force: true)
cron.reload; cron.stop; cron.status

FreeBSD::RC::Service.new("web", jail: handle)        # runs in the jail
FreeBSD::RC::Service.new("web", root: "/mnt/staging", trusted_root: true)  # chroot(8)
```

- The script is run with the action as its argument and the environment
  `service(8)` gives (`PATH`, `HOME=/`, `TERM`). No pid logic is
  re-implemented; the script decides.
- With `jail:` the script runs through `Jail::Handle#run` and files are
  read below the jail's path; with only `root:` the host's `chroot(8)`
  would run it. Both need root. `chroot(8)` is **not** a confinement: the
  script runs as root and can leave the tree. Running a script of a
  `root:` other than `/` without `jail:` therefore raises
  `UntrustedRootError` unless you pass `trusted_root: true` (only for a
  tree you control); for a guest disk use `jail:`. `exists?`, `enabled?`
  and the other reading calls are not affected (no symlinks, at most
  1 MiB).
- Failures are typed: `CommandError` (`service`, `action`, `exit_status`,
  `output` of stdout then stderr; 128 + signal if killed),
  `NotFoundError` (no script), `UntrustedRootError` (see above),
  `InvalidNameError` (service, variable or
  action names that could be shell syntax or paths). `execute` returns the
  `Result` whatever the status; `run!` and the named actions raise.
- `enabled?` reads `name=` and `rcvar=` literally from the script text
  (also `set_rcvar <var>`) and never sources it. A script without `rcvar`
  counts as enabled, as in rc.subr.

## Quirks

- `onestatus` as a normal user cannot read pid files in `/var/run` and
  reports "not running" (exit 1); use root for meaningful answers.
- An unknown action makes rc.subr print its usage and exit 1.
- `service X status` of a disabled service does nothing and exits 0;
  `running?` uses `onestatus` for that reason.
- Variables set in an rc script by shell code (computed `name`) are not
  seen; pass the right service name.

## Security

Threats considered, the controls in place and the review findings for this module: [THREAT.md](THREAT.md).
