module FreeBSD::ACL
  # Which ACL of a file (`acl_type_t`).
  enum Type : UInt32
    # The POSIX.1e access ACL.
    Access = 2
    # The POSIX.1e default ACL of a directory, inherited by new files.
    Default = 3
    # The NFSv4 ACL (ZFS, NFS).
    Nfs4 = 4
  end

  # The kind of an ACL (`acl_get_brand_np`).
  enum Brand
    Unknown = 0
    Posix   = 1
    Nfs4    = 2
  end

  # Who an entry is about (`acl_tag_t`). `UserObj`, `GroupObj`, `Mask` and
  # `Other` are POSIX.1e; `UserObj` (`owner@`), `GroupObj` (`group@`) and
  # `Everyone` (`everyone@`) are also NFSv4.
  enum Tag : UInt32
    UserObj  = 0x01
    User     = 0x02
    GroupObj = 0x04
    Group    = 0x08
    Mask     = 0x10
    Other    = 0x20
    Everyone = 0x40

    # True for the tags that carry a user or group id.
    def qualified? : Bool
      user? || group?
    end
  end

  # What an NFSv4 entry does (`acl_entry_type_t`).
  enum EntryType : UInt16
    Allow = 0x0100
    Deny  = 0x0200
    Audit = 0x0400
    Alarm = 0x0800
  end

  # Inheritance and audit flags of an NFSv4 entry (`acl_flag_t`).
  @[Flags]
  enum EntryFlags : UInt16
    # `f`: inherited by new files.
    FileInherit = 0x01
    # `d`: inherited by new directories.
    DirectoryInherit = 0x02
    # `n`: inherited one level only.
    NoPropagateInherit = 0x04
    # `i`: applies to inheriting children only, not to this file.
    InheritOnly = 0x08
    # `S`: audit successful accesses.
    SuccessfulAccess = 0x10
    # `F`: audit failed accesses.
    FailedAccess = 0x20
    # `I`: the entry was inherited.
    Inherited = 0x80
  end

  # The permission bits of an entry (`acl_perm_t`): `Execute`, `Write` and
  # `Read` of POSIX.1e ACLs, and the NFSv4 permissions (`Execute` is in
  # both; `ReadData` and friends have a directory name too).
  @[Flags]
  enum Permission : UInt32
    Execute = 0x0001
    # POSIX.1e write.
    Write = 0x0002
    # POSIX.1e read.
    Read = 0x0004
    # `r`: read a file, list a directory (`ACL_LIST_DIRECTORY`).
    ReadData = 0x0008
    # `w`: write a file, add a file to a directory (`ACL_ADD_FILE`).
    WriteData = 0x0010
    # `p`: append to a file, add a subdirectory (`ACL_ADD_SUBDIRECTORY`).
    AppendData = 0x0020
    # `R`: read extended attributes.
    ReadNamedAttrs = 0x0040
    # `W`: write extended attributes.
    WriteNamedAttrs = 0x0080
    # `D`: delete a file in a directory.
    DeleteChild = 0x0100
    # `a`: read basic attributes.
    ReadAttributes = 0x0200
    # `A`: write basic attributes.
    WriteAttributes = 0x0400
    # `d`: delete this file.
    Delete = 0x0800
    # `c`: read the ACL.
    ReadAcl = 0x1000
    # `C`: write the ACL.
    WriteAcl = 0x2000
    # `o`: change the owner.
    WriteOwner = 0x4000
    # `s`: synchronize (a no-op on FreeBSD).
    Synchronize = 0x8000

    # Every NFSv4 permission (`ACL_FULL_SET`).
    def self.full_set : Permission
      ReadData | WriteData | AppendData | ReadNamedAttrs | WriteNamedAttrs | Execute |
        DeleteChild | ReadAttributes | WriteAttributes | Delete | ReadAcl | WriteAcl |
        WriteOwner | Synchronize
    end

    # Full set without changing the ACL or the owner (`ACL_MODIFY_SET`).
    def self.modify_set : Permission
      full_set & ~(WriteAcl | WriteOwner)
    end

    # What reading needs (`ACL_READ_SET`).
    def self.read_set : Permission
      ReadData | ReadNamedAttrs | ReadAttributes | ReadAcl
    end

    # What writing needs (`ACL_WRITE_SET`).
    def self.write_set : Permission
      WriteData | AppendData | WriteNamedAttrs | WriteAttributes
    end

    # The POSIX.1e bits: read, write, execute.
    def self.posix(read : Bool = false, write : Bool = false, execute : Bool = false) : Permission
      perms = None
      perms |= Read if read
      perms |= Write if write
      perms |= Execute if execute
      perms
    end
  end
end
