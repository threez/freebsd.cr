module FreeBSD::Sysctl
  # The type of an OID (`CTLTYPE_*` in <sys/sysctl.h>).
  enum Kind : UInt32
    Node   =   1
    Int    =   2
    String =   3
    S64    =   4
    Opaque =   5
    UInt   =   6
    Long   =   7
    ULong  =   8
    U64    =   9
    U8     = 0xa
    U16    = 0xb
    S8     = 0xc
    S16    = 0xd
    S32    = 0xe
    U32    = 0xf

    # True for the integer kinds.
    def integer? : Bool
      !node? && !string? && !opaque?
    end

    # The size of one value in bytes (integer kinds; 0 otherwise).
    def width : Int32
      case self
      when U8, S8                then 1
      when U16, S16              then 2
      when Int, UInt, S32, U32   then 4
      when Long, ULong, S64, U64 then 8
      else                            0
      end
    end

    def signed? : Bool
      self.in?(Int, Long, S64, S8, S16, S32)
    end

    # The smallest and largest value this kind holds.
    def range : {Int128, Int128}
      bits = width * 8
      signed? ? {-(1_i128 << (bits - 1)), (1_i128 << (bits - 1)) - 1} : {0_i128, (1_i128 << bits) - 1}
    end
  end

  # The access flags of an OID (`CTLFLAG_*` in <sys/sysctl.h>).
  @[Flags]
  enum Flags : UInt32
    NoFetch = 0x00001000
    Stats   = 0x00002000
    CapWr   = 0x00004000
    CapRd   = 0x00008000
    Dying   = 0x00010000
    Vnet    = 0x00020000
    MPSafe  = 0x00040000
    Tun     = 0x00080000
    Skip    = 0x01000000
    Dyn     = 0x02000000
    Prison  = 0x04000000
    Secure  = 0x08000000
    Anybody = 0x10000000
    Dormant = 0x20000000
    WR      = 0x40000000
    RD      = 0x80000000
  end

  # One OID: its name, numeric MIB, kind, format and flags, from the
  # kernel's `{0,4}` (oidfmt) node. Values and descriptions are read when
  # asked for.
  struct OID
    getter name : ::String
    getter mib : Array(Int32)
    getter kind : Kind
    # The kernel's format string: `"I"`, `"IU"`, `"LU"`, `"A"`, `"S,timeval"`,
    # `"IK"` (a temperature in deci-Kelvin), `"N"` (a node), …
    getter format : ::String
    getter flags : Flags

    def initialize(@name : ::String, @mib : Array(Int32), @kind : Kind, @format : ::String, @flags : Flags)
    end

    def node? : Bool
      @kind.node?
    end

    def readable? : Bool
      @flags.rd?
    end

    def writable? : Bool
      @flags.wr?
    end

    # Set from the loader environment (loader.conf) at boot.
    def tunable? : Bool
      @flags.tun?
    end

    # A tunable that can only be set at boot (`CTLFLAG_RDTUN`).
    def boot_only? : Bool
      tunable? && !writable?
    end

    # Writable by root inside a jail (`CTLFLAG_PRISON`), or inside a vnet
    # jail for its own network stack (`CTLFLAG_VNET`).
    def jail_writable? : Bool
      @flags.prison? || @flags.vnet?
    end

    # The struct name of an opaque OID (`"timeval"` for `"S,timeval"`).
    def struct_name : ::String?
      @format.starts_with?("S,") ? @format[2..] : nil
    end

    # The one-line description sysctl(8) shows with `-d`.
    def description : ::String?
      Sysctl.query_string({0, 5}, @mib)
    end

    # The aggregation label (`-l`), e.g. for metrics exporters.
    def label : ::String?
      Sysctl.query_string({0, 6}, @mib)
    end

    # The current value (see `Sysctl.get`).
    def value : Value
      Sysctl.decode(self, Sysctl.read(@mib, @name))
    end

    # The value, or nil when it cannot be read (a node, no permission, gone).
    def value? : Value?
      value
    rescue Error
      nil
    end

    def to_s(io : IO) : Nil
      io << @name
    end

    def inspect(io : IO) : Nil
      io << "#<FreeBSD::Sysctl::OID " << @name << ' ' << @kind << " \"" << @format << "\">"
    end
  end
end
