{% if flag?(:freebsd) %}
  # <sys/inotify.h>, in libc since FreeBSD 15.
  @[Link("c")]
  lib LibInotify
    IN_NONBLOCK = 0x00000004
    IN_CLOEXEC  = 0x00100000

    # sizeof(struct inotify_event) without the name: wd, mask, cookie, len.
    EVENT_HEADER_SIZE = 16

    fun inotify_init1(flags : LibC::Int) : LibC::Int
    fun inotify_add_watch(fd : LibC::Int, pathname : LibC::Char*, mask : UInt32) : LibC::Int
    fun inotify_add_watch_at(fd : LibC::Int, dfd : LibC::Int, pathname : LibC::Char*, mask : UInt32) : LibC::Int
    fun inotify_rm_watch(fd : LibC::Int, wd : LibC::Int) : LibC::Int
  end
{% end %}
