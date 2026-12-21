require "../kqueue"
require "./handle"

# Bridge between `FreeBSD::Kqueue` and `FreeBSD::Jail`: the jail filters
# (`EVFILT_JAIL`, `EVFILT_JAILDESC`) are only available once `freebsd/jail/kqueue` (or
# `freebsd/jail/all`) is required. `freebsd/kqueue` alone does not load the jail module.
class FreeBSD::Kqueue
  # Watches the jail *jid* (`EVFILT_JAIL`, FreeBSD 15) for the given
  # events. Same semantics as `FreeBSD::Jail.watch`; `Event#jail` decodes
  # the report. `Remove` is always watched and ends the registration.
  # Raises `NotFoundError` for an unknown jid.
  def watch_jail(jid : Int, events : FreeBSD::Jail::Event = FreeBSD::Jail::Event::All, *, tag : Int = 0) : Nil
    register("jail #{jid}", jid.to_u64, Filter::Jail, flags: LibC::EV_ADD | LibC::EV_CLEAR,
      fflags: (events | FreeBSD::Jail::Event::Remove).value, tag: tag.to_u64)
  end

  # Watches the jail of a handle (`EVFILT_JAILDESC` on its jail descriptor
  # when it has one, `EVFILT_JAIL` on its jid otherwise). The descriptor
  # watch ends when the handle's descriptor is closed (`Handle#remove` and
  # `#close` do that): watch by jid to see a removal made through the handle.
  def watch_jail(handle : FreeBSD::Jail::Handle, events : FreeBSD::Jail::Event = FreeBSD::Jail::Event::All, *, tag : Int = 0) : Nil
    if desc = handle.descriptor
      watch_jail_descriptor(desc.fd, events, tag: tag)
    else
      watch_jail(handle.jid, events, tag: tag)
    end
  end

  # Watches the jail behind the jail descriptor *fd* (`EVFILT_JAILDESC`);
  # the event's ident is *fd*.
  def watch_jail_descriptor(fd : Int32, events : FreeBSD::Jail::Event = FreeBSD::Jail::Event::All, *, tag : Int = 0) : Nil
    register("jail descriptor #{fd}", fd.to_u64, Filter::JailDesc, flags: LibC::EV_ADD | LibC::EV_CLEAR,
      fflags: (events | FreeBSD::Jail::Event::Remove).value, tag: tag.to_u64)
  end
end
