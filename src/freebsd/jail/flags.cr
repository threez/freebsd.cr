module FreeBSD::Jail
  # Flags for `jail_set(2)` / `jail_get(2)` (`<sys/jail.h>`).
  #
  # The descriptor flags (`UseDesc`, `AtDesc`, `GetDesc`, `OwnDesc`) need
  # FreeBSD 15 or later.
  @[Flags]
  enum Flags
    # Create the jail if it does not exist.
    Create = 0x01
    # Update parameters of an existing jail.
    Update = 0x02
    # Attach the calling process to the jail upon creation.
    Attach = 0x04
    # Allow getting a dying jail.
    Dying = 0x08
    # Get/set the jail referenced by the `desc` parameter.
    UseDesc = 0x10
    # Find/add the jail under the jail referenced by `desc`.
    AtDesc = 0x20
    # Return a new jail descriptor in `desc`.
    GetDesc = 0x40
    # Return a new owning jail descriptor in `desc` (closing it removes the jail).
    OwnDesc = 0x80
  end

  # Values of "jailsys" parameters such as `host`, `ip4`, `ip6` and `vnet`.
  enum Sys
    Disable = 0
    New     = 1
    Inherit = 2
  end
end
