require "../../privsep"
require "../../nvlist"

module FreeBSD::Services::Accounts
  # An account the service owns (its uid lies in the policy's range).
  record Account, name : String, uid : Int32, gid : Int32, home : String, shell : String, login_class : String do
    include ::FreeBSD::Privsep::Fields
  end

  # The API of the accounts service (`FreeBSD::Services::Accounts::Api`; its
  # generated `Client` is the typed client): users, groups and ssh keys below
  # a jail root, for a program that provisions jails and is not trusted with
  # root. The client gives the jail's *root* (below a configured prefix) and
  # names; ids, homes, shells, login classes and groups must match the policy.
  # Passwords are never set: accounts get `*`, so only keys log in.
  FreeBSD::Privsep.service Api do
    # Adds group *name* with *gid*. True when added, false when the same group
    # exists; `Exists` when the name or id is taken by something else.
    rpc add_group(root : String, name : String, gid : Int32), returns: Bool
    # Removes the group; false when missing. Only groups in the policy's gid
    # range, and not while a user has it as primary group.
    rpc delete_group(root : String, name : String), returns: Bool
    # Adds user *name* with *uid*, the existing group *gid* as primary group,
    # *home*, *shell*, *login_class* (empty for none), and as member of
    # *groups*. *create_home* makes the home from the jail's skeleton. True
    # when added, false when the same user exists.
    rpc add_user(root : String, name : String, uid : Int32, gid : Int32, home : String, shell : String,
      login_class : String, groups : Array(String), create_home : Bool), returns: Bool
    # Removes the user (and its membership entries); *remove_home* also its
    # home directory when the policy allows that. False when missing.
    rpc delete_user(root : String, name : String, remove_home : Bool), returns: Bool
    # Adds *user* to *group*; false when it was a member already.
    rpc add_member(root : String, group : String, user : String), returns: Bool
    # Removes *user* from *group*; false when it was not a member.
    rpc remove_member(root : String, group : String, user : String), returns: Bool
    # Replaces `~/.ssh/authorized_keys` of *name* with *keys* (one public key
    # per element, no options). True when the file changed.
    rpc set_authorized_keys(root : String, name : String, keys : Array(String)), returns: Bool
    # The accounts in the policy's uid range.
    rpc accounts(root : String), returns: Array(Account)

    # The service is not configured, or the request names something the
    # policy does not allow (`reason` is a fixed text such as `uid`, `shell`,
    # `jail running`, `untrusted path`).
    error Denied, reason : String, benign: true
    # A malformed root, name, home or key. *reason* is a fixed text.
    error Invalid, reason : String, benign: true
    # A limit of the policy would be exceeded.
    error LimitExceeded, limit : String, benign: true
    # The name or id is in use by something else.
    error Exists, what : String, benign: true
    # Any other failure; the details stay in the service's log.
    error Failed, operation : String, benign: true
  end
end
