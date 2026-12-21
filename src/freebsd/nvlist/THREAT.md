# nvlist: security notes

Part of the library-wide [threat model and review](../../../THREAT.md), which has the threat model, the shared controls (`SafeFS`, `AtomicFile`, fail-closed defaults) and the index of all findings. Usage is in the [README](README.md).

## Summary

1 findings: 1 partly-fixed.

| ID | Severity | Status | Finding |
|---|---|---|---|
| NET-3 | low | partly-fixed | Key material survives in unwiped heap copies; README implies the caller can wipe it |

## Findings

### NET-3 Key material survives in unwiped heap copies; README implies the caller can wipe it
- Severity: low
- Status: partly-fixed
- Where: src/freebsd/nvlist/builder.cr:61,163-167 (called from src/freebsd/net/wireguard.cr:377,383,389 and ovpn.cr:318-319): keys are copied into a libnv nvlist, freed by `nvlist_destroy` without wiping. src/freebsd/net/wireguard.cr:121 (`to_slice` dup, never wiped), 111 (`Key.new` copies), 532-537 (`nvlist_unpack` copy of the reply, which holds the private key, destroyed unwiped; only `buffer` is wiped), 364-372 and 77 (`Settings.load` keeps the whole config text, including `PrivateKey`, in a Crystal String; `Base64.decode` result also unwiped). src/freebsd/net/ovpn.cr:126-127 (`KeyDirection.new` dups, so wiping the caller's own buffers does not touch the stored copy and vice versa). net/README.md:530.
- Class: network/crypto (credential/key handling and zeroization)
- Attacker / precondition: local attacker who can read freed process memory (core dump, swap, ptrace as same uid, /proc-style reads, later heap reuse bug).
- Impact: WireGuard private/preshared keys and OpenVPN data-channel keys remain in memory after the call although `NV.pack` (nv_ioctl.cr:28) and the SIOCGWG buffer (wireguard.cr:538) are wiped, which suggests they are meant to be gone.
- Evidence: grep of /usr/src/sys/contrib/libnv/bsd_nvpair.c finds no bzero/explicit_bzero, so libnv does not wipe on destroy (verified by search, not by dumping memory). README line 530 says "Key material is only as long-lived as your `KeyDirection`s: call `wipe`", which is not accurate.
- Fix: wipe the nvlist's copy (build with `nvlist_add_binary`, then walk and `explicit_bzero` the binary payloads before `nvlist_destroy`, or `nvlist_set_flags` is not enough); keep keys as one object that wipes on `close`/`finalize`; correct the README sentence.
- Control: the nvlist copy libnv keeps of key material is now wiped: `NV.wipe` / `NV.wipe_nvlist` walk the nvlist (nested lists included) and `explicit_bzero` every binary payload; called from `NV.pack` (pfsync, ovpn), from `configure_wireguard`, and on the SIOCGWG reply nvlist before it is destroyed (net/nv_ioctl.cr, net/wireguard.cr). The README sentence that implied the caller can wipe everything was replaced with an accurate description (net/README.md).
  Update (15.2.0): `WireGuard::Key#wipe`, new `WireGuard::Settings#wipe` (replaces private and preshared keys with zero keys) and `Ovpn::KeyDirection#wipe` (now `explicit_bzero`) zero stored keys. Temporary copies are wiped right after libnv has its own: `Settings#to_nvlist` goes through `WireGuard.add_key` (zeroes the `to_slice` dup), `Key.parse` wipes the `Base64.decode` result, `Config.from_nvlist` / `peer_from` wipe the `read_binary` copies of private/preshared keys (`WireGuard.secret_key?`). `Settings.load` zeroes the file text it read (best effort, via the String's buffer) in an `ensure`. Parser error messages no longer echo values (`invalid number`), key errors never carried the key, `inspect` hides secret keys. libnv's own copies were already wiped by `NV.wipe`. (src/freebsd/net/wireguard.cr, ovpn.cr, README.md updated to say what is and is not wiped.)
- Test: none automatic (needs a kernel and memory inspection); compiled and type-checked, existing specs pass.; update (15.2.0): spec/net/security_spec.cr "key material wiping (NET-3)" (Key#wipe, KeyDirection#wipe leaves caller source, add_key, Settings#wipe, no key text in exceptions/inspect); spec/net/wireguard_spec.cr message expectation updated.
- Residual risk / behaviour change (15.2.0): Crystal Strings cannot be wiped reliably. The substrings the parser cuts from the config text, `to_base64` strings and any String the caller passed (`private_key("...")`) stay on the heap until GC reuse; `Settings.load` only zeroes the original file text. A `Key` is a value type: copies (in `Settings`, `Config`, caller variables) each need their own wipe, and `Config`/`Peer` keys returned by `Interface#wireguard` are not wiped automatically. `Key#to_slice` still returns an unwiped dup to the caller. WireGuard parse error for a bad number no longer includes the offending value.
