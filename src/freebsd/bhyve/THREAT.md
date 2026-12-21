# bhyve: security notes

Part of the library-wide [threat model and review](../../../THREAT.md), which has the threat model, the shared controls (`SafeFS`, `AtomicFile`, fail-closed defaults) and the index of all findings. Usage is in the [README](README.md).

## Summary

3 findings: 3 fixed.

| ID | Severity | Status | Finding |
|---|---|---|---|
| JAIL-7 | medium | fixed | bhyve VNC password (and other secrets) are placed on the bhyve command line |
| JAIL-8 | low | fixed | bhyve error output is buffered without a limit |
| JAIL-9 | low | fixed | VM name beginning with `-` becomes an option of bhyve/bhyveload |

## Also affected

Findings recorded under another module that touch this one:

- CORE-14 (info, not-applicable): `Process.run` sites (pkg, chroot, bhyve): classification note (see [THREAT.md](../../../THREAT.md))
- JAIL-5 (medium, partly-fixed): Jailed child (and bhyve) inherit every non-CLOEXEC fd of the parent; libvmmapi's fds are such (see [src/freebsd/jail/THREAT.md](../jail/THREAT.md))

## Controls already in place

- bhyve/guest.cr:77,116 bhyve and bhyveload are started with an argv array (no shell) and by absolute path (bhyve/spec.cr:6,9).
- bhyve/spec.cr:36-37,68,96,183,252,319 and vm.cr:99 the VM name (no `/`, NUL, `.`, `..`, at most 229 bytes), memory size, NUMA policy, UUID, keyboard layout and config variable name are validated. Spec.cr:456-461 identity strings (serial, model, revision) must be printable ASCII without `,`. Line 493 checks the MAC address. Line 511 checks the MTU.
- bhyve/spec.cr:653 configuration goes to bhyve as `-o key=value` arguments, so values containing `,` cannot inject extra `-s` device options.
- bhyve/vm.cr:394-401 guest memory access is limited to ranges inside system-memory mappings. Line 413 the loop is bounded by the requested size. Checked arithmetic (`+` overflow raises).

## Findings

### JAIL-7 bhyve VNC password (and other secrets) are placed on the bhyve command line
- Severity: medium
- Status: fixed
- Where: bhyve/spec.cr:518-523 (`framebuffer password:`), 651-657 (`to_args`: `-o pci.0.N.0.password=...`), 279 (`fw_cfg string:`), 289 (tpm path), 313 (smbios values).
- Class: network/crypto (credential handling)
- Attacker / precondition: any local user on the host (default `security.bsd.see_other_uids=1`) can read `ps -auxww` / `procstat -c` of the bhyve process.
- Impact: the VNC password is visible to all local users for the lifetime of the guest, so they can take over the guest console.
- Evidence: `options["password"] = password` followed by `args << "-o" << "#{key}=#{value}"`; bhyve (`-k` config file) is not used by `Guest`.
- Fix: write the configuration to a 0600 file (`Spec#to_s` already produces a bhyve `-k` file) created with `O_EXCL` in a 0700 directory and pass `-k`, or document that `password:` is process-visible.
- Control: `Spec#secret_keys` tracks the VNC password; `Spec#to_args(secrets_file)` omits secrets from `-o` and passes `-k file`; `Guest.launch` writes them with `Guest.with_secrets_file` to a 0600 file (SafeFS, no overwrite) in a fresh 0700 directory under the temp dir and removes both when bhyve has started (or on any failure). A password with newline/CR/NUL is refused (would inject config lines).
- Test: spec/bhyve/security_spec.cr "FreeBSD::Bhyve secrets (JAIL-7)".
- Residual risk / behaviour change: `Spec#to_args` without argument (public API) still puts the password in the arguments, documented. fw_cfg `string:` values and other spec values remain on the command line. The temp dir comes from `Dir.tempdir` (honours TMPDIR); a guest start needs a writable temp dir.

### JAIL-8 bhyve error output is buffered without a limit
- Severity: low
- Status: fixed
- Where: bhyve/guest.cr:33,88-93 (`IO.copy(pipe, errors)` into `IO::Memory`), 228-230
- Class: resource exhaustion
- Attacker / precondition: a guest that makes bhyve log continuously (for example when `verbose_msr`, spec.cr:229, is on; other bhyve messages are guest-triggerable too, which I did not enumerate).
- Impact: the memory of the managing process grows without bound for the life of the guest. The reader is started in `initialize` and is never truncated.
- Fix: keep only the last N KiB (ring buffer) of stderr.
- Control: bhyve's stderr is copied through `Guest.copy_tail`, keeping only the last 64 KiB (`ERROR_OUTPUT_LIMIT`).
- Test: spec/bhyve/security_spec.cr "FreeBSD::Bhyve error output (JAIL-8)".
- Residual risk / behaviour change: `error_output` and the GuestError text now show only the last 64 KiB. bhyveload's output is still captured whole (short-lived).

### JAIL-9 VM name beginning with `-` becomes an option of bhyve/bhyveload
- Severity: low
- Status: fixed
- Where: bhyve/vm.cr:98-106 (`valid_name?` allows leading `-`), bhyve/spec.cr:655 (`args << @name`), bhyve/guest.cr:114 (`args << spec.name`)
- Class: process execution (argument injection)
- Attacker / precondition: whoever supplies the VM name.
- Impact: a name such as `-o` or `-S` is parsed as a bhyve/bhyveload option, since the name is the last positional argument without `--`. A name like `-h` is then reported as a usage error; a crafted one changes behaviour.
- Fix: reject names starting with `-` in `valid_name?` (or insert `--` before the name; both programs use getopt).
- Control: `VM.valid_name?` rejects names starting with `-` (bhyve/vm.cr), so Spec, Guest and VM.open raise InvalidError.
- Test: spec/bhyve/security_spec.cr "FreeBSD::Bhyve VM names (JAIL-9)".
- Residual risk / behaviour change: VMs that already exist with a leading-dash name cannot be opened by this library.
