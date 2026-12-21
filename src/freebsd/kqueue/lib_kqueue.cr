{% if flag?(:freebsd) %}
  # Constants of <sys/event.h> that Crystal's own `LibC` does not declare
  # (it knows `EVFILT_READ`, `EVFILT_TIMER`, `EVFILT_USER`, `EV_ADD`,
  # `Kevent` … and `kqueue1`/`kevent`).
  lib LibKqueue
    EVFILT_VNODE    =  -4_i16
    EVFILT_PROC     =  -5_i16
    EVFILT_SIGNAL   =  -6_i16
    EVFILT_JAIL     = -14_i16
    EVFILT_JAILDESC = -15_i16

    EV_DISABLE   = 0x0008_u16
    EV_KEEPUDATA = 0x0200_u16

    NOTE_FFNOP = 0x00000000_u32

    NOTE_SECONDS  = 0x00000001_u32
    NOTE_MSECONDS = 0x00000002_u32
    NOTE_USECONDS = 0x00000004_u32
    NOTE_NSECONDS = 0x00000008_u32

    NOTE_EXIT  = 0x80000000_u32
    NOTE_FORK  = 0x40000000_u32
    NOTE_EXEC  = 0x20000000_u32
    NOTE_TRACK = 0x00000001_u32

    NOTE_JAIL_MULTI    = 0x08000000_u32
    NOTE_JAIL_CTRLMASK = 0xf0000000_u32
  end
{% end %}
