# host: security notes

Part of the library-wide [threat model and review](../../../THREAT.md), which has the threat model, the shared controls (`SafeFS`, `AtomicFile`, fail-closed defaults) and the index of all findings. Usage is in the [README](README.md).

## Controls already in place

- host/disk.cr:162-165 devstat memory freed in `ensure`; host/memzone.cr:77-79 `memstat_mtl_free` in `ensure`; host/api.cr:130, memzone.cr:126 short `vm.swap_info` values rejected before decoding; host/cpu.cr:76 `kern.cp_times` shape checked.
