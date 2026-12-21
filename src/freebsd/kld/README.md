# FreeBSD::Kld

The kernel linker (kld(4)): which kernel modules are loaded, what they
contain, and loading and unloading them, like kldstat(8), kldload(8) and
kldunload(8).

```crystal
require "freebsd/kld"
```

> **Platform:** FreeBSD. On other platforms the shard compiles, and every
> call raises `FreeBSD::Kld::UnsupportedPlatformError`. Listing works for
> everyone, also inside jails; loading and unloading need root on the host
> and a securelevel of 0 or below.

## Files

The kernel linker holds files: the kernel itself (id 1) and every loaded
`.ko`, each with the modules it contains.

```crystal
FreeBSD::Kld.files.each { |file| puts file }
#  1  103 0xffffffff80200000  23520c8 kernel
#  2    1 0xffffffff82553000   380270 vmm.ko
#  …

zfs = FreeBSD::Kld.find("zfs")  # by name, with or without ".ko" (kldstat -n)
zfs.id                          # => 6
zfs.path                        # => "/boot/kernel/zfs.ko"
zfs.refs                        # files depending on it, plus one
zfs.address, zfs.size           # where it lives in kernel memory
FreeBSD::Kld.find?("if_disc")   # => nil (not loaded)
FreeBSD::Kld.file(1).kernel?    # => true
```

`LinkerFile#to_s` is the kldstat(8) row.

## Modules

A file contains modules (`DECLARE_MODULE` units: drivers, file systems,
syscalls, …). The kernel's own modules are the drivers built into it.

```crystal
FreeBSD::Kld.find("kernel").modules.map(&.name) # => ["cubic", "if_lo", …]
FreeBSD::Kld.modules                            # every module, with its file_id
mod = FreeBSD::Kld.module?("if_bridge")         # kldstat -m
mod.try(&.file)                                 # the LinkerFile holding it
```

`loaded?` asks both: a loaded file of that name, or a module of that
name, so drivers compiled into the kernel count as loaded.

```crystal
FreeBSD::Kld.loaded?("if_lo")     # => true (built into GENERIC)
FreeBSD::Kld.loaded?("if_bridge") # => true once if_bridge.ko is loaded
```

## Loading and unloading (root)

```crystal
file = FreeBSD::Kld.load("if_disc")                # kldload; dependencies come along
FreeBSD::Kld.load("/boot/modules/foo.ko", path: true) # a file path needs path: true (a bare name must not contain "/")
FreeBSD::Kld.ensure_loaded("if_disc")              # kldload -n: false when already there
file.unload                                        # kldunload
FreeBSD::Kld.unload("if_disc", force: true)        # kldunload -f
```

`load` searches `kern.module_path` and returns the new `LinkerFile`. It
raises `AlreadyLoadedError` when the file, or a module in it, is loaded
already (also when built into the kernel); `ensure_loaded` checks
`loaded?` first and returns whether it loaded anything.

`unload` takes a name or an id. Files loaded by the kernel as a
dependency, or with other files depending on them, raise `BusyError`.

## Kernel symbols

```crystal
FreeBSD::Kld.symbol("kernel_sysctl")           # => KernelSymbol(address: 0xffffffff…, size: 282)
FreeBSD::Kld.symbol("zfs_ioctl", "zfs")        # only in one file
FreeBSD::Kld.symbol?("no_such_symbol")         # => nil
```

## Used by

- `FreeBSD::Net.create` loads the interface kind's module (`if_bridge`,
  `if_epair`, `if_wg`, …) before creating, like ifconfig(8).
- `FreeBSD::Netgraph.ether` loads `ng_ether`.
- `FreeBSD::MAC.loaded?` / `.load` for the policy modules.
- `FreeBSD::Bhyve.available?` checks for `vmm`.

## Errors

| Error | When |
|---|---|
| `NotFoundError` | no such file (not loaded, not in `kern.module_path`), module or symbol |
| `AlreadyLoadedError` | `load` of a file or module that is there already |
| `PermissionError` | not root, in a jail, or securelevel above 0 |
| `BusyError` | unloading a file in use or loaded by the kernel |
| `InvalidError` | not a kernel module (`ENOEXEC`, `EFTYPE`), bad argument |
| `SystemError` | anything else |

All carry `op` (`"kldload"`, `"kldunload"`, …) and `errno`.

## Security

Threats considered, the controls in place and the review findings for this module: [THREAT.md](THREAT.md).
