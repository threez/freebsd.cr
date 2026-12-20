module FreeBSD::Users
  # A login class from login.conf(5) (`login_cap(3)`): typed access to its
  # capabilities, with `tc=` references already expanded.
  #
  # ```
  # lc = FreeBSD::Users::LoginClass.get("staff")
  # lc.name                 # => "staff" ("default" when no such class)
  # lc.str("path")          # => "/sbin /bin ..."
  # lc.size("memorylocked") # => 262144 (256K)
  # lc.time("idletime")     # => nil when not set
  # lc.bool("ignoretime")   # => false
  # ```
  #
  # login_cap(3) always reads the *host's* `/etc/login.conf` (and
  # `/etc/login.conf.db` when `cap_mkdb(1)` was run): there is no root
  # prefix. To inspect a jail's classes, run in that jail.
  class LoginClass
    # `LOGIN_*` flags of `setusercontext(3)`.
    @[Flags]
    enum Context : UInt32
      Group       = 0x0001
      Login       = 0x0002
      Path        = 0x0004
      Priority    = 0x0008
      Resources   = 0x0010
      Umask       = 0x0020
      User        = 0x0040
      Env         = 0x0080
      Mac         = 0x0100
      CpuMask     = 0x0200
      KernelClass = 0x0400

      # LOGIN_SETALL
      def self.all : Context
        Context.new(0x07ff)
      end
    end

    # What numeric lookups return for "unlimited" / "infinity"
    # (RLIM_INFINITY).
    INFINITY = Int64::MAX

    # Sentinels to tell "capability not set" from "error" from a value.
    private NOT_SET = Int64::MIN + 1
    private FAILED  = Int64::MIN + 2

    # The class actually found: *name* as asked, or `default` when
    # login.conf has no such class.
    getter name : String

    # Opens class *name* (empty or unknown names give `default`, as
    # login_getclassbyname(3) does). Raises `NotFoundError` when
    # login.conf has no `default` either.
    def self.get(name : String = "") : LoginClass
      {% if flag?(:freebsd) %}
        lc = LibUsers.login_getclassbyname(name, nil)
        raise NotFoundError.new("login_getclassbyname", "no login class #{name.inspect} and no default in /etc/login.conf") if lc.null?
        new(lc)
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # The class of *user*; the `root` class for uid 0 with no class set,
    # as login_getpwclass(3) does.
    def self.for(user : User) : LoginClass
      if user.login_class.empty? && user.uid == 0
        lc = get("root")
        return lc if lc.name == "root"
      end
      get(user.login_class)
    end

    # True when login.conf defines exactly this class.
    def self.exists?(name : String) : Bool
      get(name).name == name
    end

    {% if flag?(:freebsd) %}
      protected def initialize(@lc : LibUsers::LoginCap*)
        @name = String.new(@lc.value.lc_class)
      end

      def finalize
        close
      end
    {% else %}
      protected def initialize
        @name = ""
      end
    {% end %}

    # Frees the underlying login_cap_t. Using the class afterwards raises.
    def close : Nil
      {% if flag?(:freebsd) %}
        LibUsers.login_close(@lc) unless @lc.null?
        @lc = Pointer(LibUsers::LoginCap).null
      {% end %}
    end

    # A string capability (`path`, `lang`, `copyright`), nil when not set.
    def str(cap : String) : String?
      {% if flag?(:freebsd) %}
        ptr = LibUsers.login_getcapstr(open_lc, cap, nil, nil)
        ptr.null? ? nil : String.new(ptr)
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # A number capability (`priority`, `umask` is octal text: use `str`).
    # `unlimited` and `infinity` give `INFINITY`. Nil when not set.
    def num(cap : String) : Int64?
      {% if flag?(:freebsd) %}
        value = LibUsers.login_getcapnum(open_lc, cap, NOT_SET, FAILED)
        number(cap, value)
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # A size capability in bytes (`memorylocked=256K`, `datasize=1g500m`).
    # `unlimited` gives `INFINITY`. Nil when not set.
    def size(cap : String) : Int64?
      {% if flag?(:freebsd) %}
        number(cap, LibUsers.login_getcapsize(open_lc, cap, NOT_SET, FAILED))
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # A time capability in seconds (`idletime=2h30m`, `cputime=1w`).
    # `unlimited` gives `INFINITY`. Nil when not set.
    def time(cap : String) : Int64?
      {% if flag?(:freebsd) %}
        number(cap, LibUsers.login_getcaptime(open_lc, cap, NOT_SET, FAILED))
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # A boolean capability: true when present, false when absent or
    # negated with `cap@`.
    def bool(cap : String) : Bool
      {% if flag?(:freebsd) %}
        LibUsers.login_getcapbool(open_lc, cap, 0) != 0
      {% else %}
        false
      {% end %}
    end

    # Applies this class to the calling process for *user* with
    # setusercontext(3): *flags* picks what is set (group, resource
    # limits, umask, priority, environment, login class, and with `User`
    # the uid). Needs root for most of them and changes the process
    # irreversibly: call it in a forked child.
    def setup(user : User, uid : Int, flags : Context) : Nil
      {% if flag?(:freebsd) %}
        pw = LibUsers.pw_scan(user.to_line, LibUsers::PWSCAN_MASTER)
        raise InvalidError.new("pw_scan", "libutil rejected the passwd line for #{user.name}") if pw.null?
        begin
          if LibUsers.setusercontext(open_lc, pw, uid.to_u32, flags.value) != 0
            raise Error.from_errno("setusercontext", user.name)
          end
        ensure
          ::LibC.free(pw)
        end
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # The login class the calling process runs in (getloginclass(2)).
    def self.current : String
      {% if flag?(:freebsd) %}
        buf = Bytes.new(256)
        raise Error.from_errno("getloginclass", "") if LibUsers.getloginclass(buf, buf.size) != 0
        String.new(buf.to_unsafe)
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # Moves the calling process (and so the resource accounting of
    # rctl(8) `loginclass:` rules) into class *name* (setloginclass(2)).
    # Root only: others get `PermissionError`. The class need not exist
    # in login.conf.
    def self.current=(name : String) : String
      {% if flag?(:freebsd) %}
        raise Error.from_errno("setloginclass", name) if LibUsers.setloginclass(name) != 0
        name
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    {% if flag?(:freebsd) %}
      private def open_lc : LibUsers::LoginCap*
        raise Error.new("login_cap", "login class #{@name} is closed") if @lc.null?
        @lc
      end

      private def number(cap : String, value : Int64) : Int64?
        case value
        when NOT_SET then nil
        when FAILED  then raise InvalidError.new("login_cap", "login class #{@name}: capability #{cap} is not a valid value")
        else              value
        end
      end
    {% end %}
  end
end
