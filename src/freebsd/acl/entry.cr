module FreeBSD::ACL
  # The id of an entry without one (`ACL_UNDEFINED_ID`).
  UNDEFINED_ID = 0xffff_ffff_u32

  # One entry of an ACL: `struct acl_entry`. `type` and `flags` exist only
  # in NFSv4 ACLs (nil and none in POSIX.1e). `id` is the uid or gid of a
  # `User` or `Group` entry, nil for the others.
  record Entry, tag : Tag, permissions : Permission, id : UInt32? = nil,
    type : EntryType? = nil, flags : EntryFlags = EntryFlags::None do
    # A POSIX.1e entry (`u::rw-`, `g:wheel:r-x`, `m::rwx`, `o::---`).
    def self.posix(tag : Tag, permissions : Permission, *, id : Int | UInt32? = nil) : Entry
      new(tag, permissions, id.try(&.to_u32))
    end

    # An NFSv4 entry: *type* (`:allow`, `:deny`, …) for *tag* (`:user_obj`
    # for `owner@`, `:user`, `:group_obj`, `:group`, `:everyone`).
    def self.nfs4(type : EntryType, tag : Tag, permissions : Permission, *, id : Int | UInt32? = nil,
                  flags : EntryFlags = EntryFlags::None) : Entry
      new(tag, permissions, id.try(&.to_u32), type, flags)
    end

    # True for an NFSv4 entry.
    def nfs4? : Bool
      !type.nil?
    end

    # The NFSv4 permission letters of `getfacl` (`rwxpDdaARWcCos`, `-` for
    # a missing one, in that order).
    def permission_letters : String
      String.build do |io|
        PERMISSION_LETTERS.each { |perm, letter| io << (permissions.includes?(perm) ? letter : '-') }
      end
    end

    # The NFSv4 flag letters of `getfacl` (`fdniSFI`, `-` for a missing one).
    def flag_letters : String
      String.build do |io|
        FLAG_LETTERS.each { |flag, letter| io << (flags.includes?(flag) ? letter : '-') }
      end
    end
  end

  # The letters of the compact NFSv4 text form, in the order it writes them.
  PERMISSION_LETTERS = {
    {Permission::ReadData, 'r'}, {Permission::WriteData, 'w'}, {Permission::Execute, 'x'},
    {Permission::AppendData, 'p'}, {Permission::DeleteChild, 'D'}, {Permission::Delete, 'd'},
    {Permission::ReadAttributes, 'a'}, {Permission::WriteAttributes, 'A'},
    {Permission::ReadNamedAttrs, 'R'}, {Permission::WriteNamedAttrs, 'W'},
    {Permission::ReadAcl, 'c'}, {Permission::WriteAcl, 'C'}, {Permission::WriteOwner, 'o'},
    {Permission::Synchronize, 's'},
  }

  # The flag letters of the compact NFSv4 text form.
  FLAG_LETTERS = {
    {EntryFlags::FileInherit, 'f'}, {EntryFlags::DirectoryInherit, 'd'},
    {EntryFlags::NoPropagateInherit, 'n'}, {EntryFlags::InheritOnly, 'i'},
    {EntryFlags::SuccessfulAccess, 'S'}, {EntryFlags::FailedAccess, 'F'}, {EntryFlags::Inherited, 'I'},
  }
end
