module FreeBSD::Sandbox
  # :nodoc:
  # The `daemonize` directive: detach from the terminal before the Crystal
  # runtime and any graph process exists, so the whole tree lives below the
  # daemon. Runs in the outermost `Crystal.main_user_code` frame, therefore:
  #
  # * the raw `argc`/`argv` are used (`ARGV` is not set up yet) and the flag
  #   is removed from them, so the program never sees it;
  # * only plain libc calls are made (a `File` would start the event loop,
  #   which every process forked later inherits half-initialised);
  # * the parent leaves only after the daemon wrote its pidfile (a status
  #   byte over a pipe), so `service start` and `service status` cannot race.
  #
  # Returns the new `argc`. Does nothing when *flag* is given and absent.
  def self.__daemonize(argc : Int32, argv : UInt8**, flag : String?, pidfile : String?, log : String?) : Int32
    {% if flag?(:freebsd) || flag?(:dragonfly) %}
      if flag
        found = -1
        (1...argc).each do |i|
          if LibC.strcmp(argv[i], flag.to_unsafe) == 0
            found = i
            break
          end
        end
        return argc if found < 0
        (found...(argc - 1)).each { |i| argv[i] = argv[i + 1] }
        argv[argc - 1] = Pointer(UInt8).null
        argc -= 1
      end
      # A re-executed `restart:` child is already below the daemon.
      return argc unless LibC.getenv(::FreeBSD::Privsep::Graph::ENV_RESPAWN).null?

      ready = uninitialized LibC::Int[2]
      __daemonize_fail("pipe") if LibC.pipe(ready) != 0
      pid = LibC.fork
      __daemonize_fail("fork") if pid < 0

      if pid > 0
        # Original process: wait for the daemon's verdict.
        LibC.close(ready[1])
        byte = 1_u8
        count = LibC.read(ready[0], pointerof(byte).as(Void*), 1)
        LibC._exit(count == 1 && byte == 0_u8 ? 0 : 1)
      end

      LibC.close(ready[0])
      LibPrivsep.setsid
      LibC.chdir("/")
      null = LibC.open("/dev/null", LibC::O_RDWR)
      logfd = log ? LibC.open(log.to_unsafe, LibC::O_WRONLY | LibC::O_CREAT | LibC::O_APPEND, 0o640) : null
      pidfd = pidfile ? LibC.open(pidfile.to_unsafe, LibC::O_WRONLY | LibC::O_CREAT | LibC::O_TRUNC, 0o644) : -1
      if null < 0 || logfd < 0 || (pidfile && pidfd < 0)
        LibC.write(2, "daemonize: cannot open the log or pidfile\n".to_unsafe.as(Void*), 41)
        byte = 1_u8
        LibC.write(ready[1], pointerof(byte).as(Void*), 1)
        LibC._exit(1)
      end
      if pidfd >= 0
        text = "#{LibC.getpid}\n"
        LibC.write(pidfd, text.to_unsafe.as(Void*), text.bytesize)
        LibC.close(pidfd)
      end
      LibC.dup2(null, 0)
      LibC.dup2(logfd, 1)
      LibC.dup2(logfd, 2)
      LibC.close(null) if null > 2
      LibC.close(logfd) if logfd > 2 && logfd != null
      byte = 0_u8
      LibC.write(ready[1], pointerof(byte).as(Void*), 1)
      LibC.close(ready[1])
    {% end %}
    argc
  end

  # :nodoc:
  def self.__daemonize_fail(what : String) : NoReturn
    {% if flag?(:freebsd) || flag?(:dragonfly) %}
      message = "daemonize: #{what} failed\n"
      LibC.write(2, message.to_unsafe.as(Void*), message.bytesize)
    {% end %}
    LibC._exit(1)
  end
end
