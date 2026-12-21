module FreeBSD::FileFlags
  # The bits of `st_flags` (<sys/stat.h>). `NoDump` to `Hidden` are the
  # `UF_*` flags (owner or root), the `Sys…` ones and `Snapshot` the
  # `SF_*` flags (root, securelevel <= 0).
  @[Flags]
  enum Flag : UInt32
    # `nodump`: skipped by dump(8).
    NoDump = 0x1
    # `uchg`: may not be changed.
    UserImmutable = 0x2
    # `uappnd`: writes may only append.
    UserAppend = 0x4
    # `opaque`: a directory that hides the one below it in a union mount.
    Opaque = 0x8
    # `uunlnk`: may not be removed or renamed.
    UserNoUnlink = 0x10
    # File system compressed the file (no keyword).
    Compressed = 0x20
    # Renames and deletes are tracked (no keyword).
    Tracked = 0x40
    # `system`: the Windows system bit.
    System = 0x80
    # `sparse`
    Sparse = 0x100
    # `offline`
    Offline = 0x200
    # `reparse`: a Windows reparse point.
    Reparse = 0x400
    # `uarch`: needs archiving (the Windows archive bit).
    UserArchive = 0x800
    # `rdonly`: the DOS read-only bit.
    ReadOnly = 0x1000
    # `hidden`
    Hidden = 0x8000
    # `arch`: archived (root).
    SysArchived = 0x10000
    # `schg`: may not be changed, not even by root, until the securelevel
    # drops (root).
    SysImmutable = 0x20000
    # `sappnd`: writes may only append (root).
    SysAppend = 0x40000
    # `sunlnk`: may not be removed or renamed (root).
    SysNoUnlink = 0x100000
    # `snapshot`: a file system snapshot; the file system sets it.
    Snapshot = 0x200000

    # True when this has a system flag (`SF_*`).
    def system_flags? : Bool
      (value & FileFlags::SYSTEM_MASK) != 0
    end

    # The keywords of the set flags, as fflagstostr(3) writes them
    # (libc's table order, which is by keyword name for the user flags; flags
    # without a keyword are left out).
    def keywords : Array(String)
      FileFlags::KEYWORDS.compact_map { |flag, word| word if includes?(flag) }
    end

    # The comma separated keywords (`"nodump,uchg"`), empty for none.
    def to_s(io : IO) : Nil
      keywords.join(io, ',')
    end
  end

  # The flags the owner may change (`UF_SETTABLE`).
  USER_MASK = 0x0000ffff_u32
  # The flags root may change (`SF_SETTABLE`).
  SYSTEM_MASK = 0xffff0000_u32

  # The keyword fflagstostr(3) writes for each flag, in the order it
  # writes them.
  KEYWORDS = {
    Flag::SysAppend     => "sappnd",
    Flag::SysArchived   => "arch",
    Flag::SysImmutable  => "schg",
    Flag::SysNoUnlink   => "sunlnk",
    Flag::Snapshot      => "snapshot",
    Flag::UserAppend    => "uappnd",
    Flag::UserArchive   => "uarch",
    Flag::Hidden        => "hidden",
    Flag::UserImmutable => "uchg",
    Flag::NoDump        => "nodump",
    Flag::UserNoUnlink  => "uunlnk",
    Flag::Offline       => "offline",
    Flag::Opaque        => "opaque",
    Flag::ReadOnly      => "rdonly",
    Flag::Reparse       => "reparse",
    Flag::Sparse        => "sparse",
    Flag::System        => "system",
  }

  # Every keyword strtofflags(3) accepts, with its aliases.
  ALIASES = {
    "nodump" => Flag::NoDump, "uchg" => Flag::UserImmutable, "uchange" => Flag::UserImmutable,
    "uimmutable" => Flag::UserImmutable, "uappnd" => Flag::UserAppend, "uappend" => Flag::UserAppend,
    "opaque" => Flag::Opaque, "uunlnk" => Flag::UserNoUnlink, "uunlink" => Flag::UserNoUnlink,
    "usystem" => Flag::System, "system" => Flag::System, "usparse" => Flag::Sparse,
    "sparse" => Flag::Sparse, "uoffline" => Flag::Offline, "offline" => Flag::Offline,
    "ureparse" => Flag::Reparse, "reparse" => Flag::Reparse, "uarch" => Flag::UserArchive,
    "uarchive" => Flag::UserArchive, "urdonly" => Flag::ReadOnly, "rdonly" => Flag::ReadOnly,
    "readonly" => Flag::ReadOnly, "uhidden" => Flag::Hidden, "hidden" => Flag::Hidden,
    "arch" => Flag::SysArchived, "archived" => Flag::SysArchived, "schg" => Flag::SysImmutable,
    "schange" => Flag::SysImmutable, "simmutable" => Flag::SysImmutable, "sappnd" => Flag::SysAppend,
    "sappend" => Flag::SysAppend, "sunlnk" => Flag::SysNoUnlink, "sunlink" => Flag::SysNoUnlink,
    "snapshot" => Flag::Snapshot,
  }
end
