# Entry point for access control lists: acl(3), both NFSv4 ACLs (ZFS, NFS)
# and POSIX.1e ACLs (UFS with `acls`), like getfacl(1) and setfacl(1).
#
# Provides:
# - `FreeBSD::ACL.get` / `.set` / `.delete` — the ACL of a path (symlinks are
#   not followed unless `follow: true`) or an open file, as a `List` of typed `Entry` records
# - `FreeBSD::ACL::List#to_text` / `FreeBSD::ACL.parse` — the compact,
#   verbose and POSIX.1e text forms (`acl_to_text_np`, `acl_from_text`)
# - `FreeBSD::ACL::List#trivial?` / `#mode` / `#strip` and `ACL.extended?` —
#   whether an ACL says more than the mode bits
# - `FreeBSD::ACL.nfs4?` / `.posix1e?` — what a file system supports
#
# ```
# require "freebsd/acl"
#
# acl = FreeBSD::ACL.get("/tank/share")
# puts acl.to_text(verbose: true)
# acl.entries.insert(0, FreeBSD::ACL::Entry.nfs4(:allow, :user, FreeBSD::ACL::Permission.modify_set,
#   id: 1001, flags: FreeBSD::ACL::EntryFlags::FileInherit | FreeBSD::ACL::EntryFlags::DirectoryInherit))
# FreeBSD::ACL.set("/tank/share", acl)
# FreeBSD::ACL.parse("owner@:rwxp::allow,everyone@:r-x---::allow")
# ```
#
# Reading needs read access to the file; setting an ACL needs to own it
# (or root). A file system must have ACLs enabled: ZFS and NFS have NFSv4
# ACLs, UFS needs the `acls` or `nfsv4acls` mount option; otherwise
# `NotSupportedError`.
module FreeBSD::ACL
  # True when running on a platform with acl(3) (FreeBSD).
  SUPPORTED = {{ flag?(:freebsd) }}
end

require "./acl/errors"
require "./acl/types"
require "./acl/entry"
require "./acl/lib_acl"
require "./acl/list"
require "./acl/api"
