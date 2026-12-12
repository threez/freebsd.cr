# Bindings for libjail(3) (`-ljail`, part of the FreeBSD base system) plus
# the jail syscalls that live in libc.
#
# libjail does the heavy lifting: it resolves a parameter name to its kernel
# type via the `security.jail.param.*` sysctl tree (`jailparam_init`),
# converts between strings and the kernel's binary representation
# (`jailparam_import` / `jailparam_export`), builds the `jail_set(2)` /
# `jail_get(2)` iovecs (including bool `no`-negation and array probing) and
# captures the kernel's error text in the global `jail_errmsg`.

{% if flag?(:freebsd) %}
  @[Link("jail")]
  lib LibJail
    # jailparam.jp_flags
    JP_RAWVALUE = 0x01_u32
    JP_BOOL     = 0x02_u32
    JP_NOBOOL   = 0x04_u32
    JP_JAILSYS  = 0x08_u32
    JP_KEYVALUE = 0x10_u32

    JAIL_ERRMSGLEN = 1024

    # jailparam.jp_structtype (libjail-private, mirrored from jail.c)
    JPS_IN_ADDR  = 1
    JPS_IN6_ADDR = 2

    # sysctl(3) type bits of jailparam.jp_ctltype
    CTLTYPE        =        0xf_u32
    CTLTYPE_NODE   =          1_u32
    CTLTYPE_INT    =          2_u32
    CTLTYPE_STRING =          3_u32
    CTLTYPE_S64    =          4_u32
    CTLTYPE_STRUCT =          5_u32
    CTLTYPE_UINT   =          6_u32
    CTLTYPE_LONG   =          7_u32
    CTLTYPE_ULONG  =          8_u32
    CTLTYPE_U64    =          9_u32
    CTLFLAG_RD     = 0x80000000_u32
    CTLFLAG_WR     = 0x40000000_u32
    CTLFLAG_TUN    = 0x00080000_u32

    struct Jailparam
      jp_name : LibC::Char*
      jp_value : Void*
      jp_valuelen : LibC::SizeT
      jp_elemlen : LibC::SizeT
      jp_ctltype : Int32
      jp_structtype : Int32
      jp_flags : UInt32
    end

    # Last error text from any libjail call (process global, not thread-safe).
    $jail_errmsg : LibC::Char[1024]

    fun jail_getid(name : LibC::Char*) : Int32
    fun jail_getname(jid : Int32) : LibC::Char*
    fun jailparam_all(jpp : Jailparam**) : Int32
    fun jailparam_init(jp : Jailparam*, name : LibC::Char*) : Int32
    fun jailparam_import(jp : Jailparam*, value : LibC::Char*) : Int32
    fun jailparam_import_raw(jp : Jailparam*, value : Void*, valuelen : LibC::SizeT) : Int32
    fun jailparam_set(jp : Jailparam*, njp : UInt32, flags : Int32) : Int32
    fun jailparam_get(jp : Jailparam*, njp : UInt32, flags : Int32) : Int32
    fun jailparam_export(jp : Jailparam*) : LibC::Char*
    fun jailparam_free(jp : Jailparam*, njp : UInt32) : Void

    # Syscalls (libc). jail_set/jail_get are reached through libjail.
    fun jail_attach(jid : Int32) : Int32
    fun jail_remove(jid : Int32) : Int32
    fun jail_attach_jd(fd : Int32) : Int32
    fun jail_remove_jd(fd : Int32) : Int32
  end
{% end %}
