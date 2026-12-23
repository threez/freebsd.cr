require "./api"
require "../../rc"
require "../../capsicum"

module FreeBSD::Services::RcConf
  # Rights of the `/etc` descriptors of a handler that may write: what
  # `RC::Conf.set` needs below it (open, read, create and rename a temporary
  # file, chmod/chown it, fsync, create `rc.conf.d`, clean the temporary file
  # up on a failure). Not given: `fexecve`, `mmap`, `ftruncate`, `symlinkat`,
  # `linkat`, `futimes`, `fchflags`.
  WRITE_RIGHTS = [
    (1_u64 << 57) | 0x0000000000000001_u64,                            # read
    (1_u64 << 57) | 0x0000000000000002_u64,                            # write
    (1_u64 << 57) | 0x000000000000000c_u64,                            # seek
    (1_u64 << 57) | 0x0000000000000040_u64,                            # create
    (1_u64 << 57) | 0x0000000000000100_u64,                            # fsync
    (1_u64 << 57) | 0x0000000000000400_u64,                            # lookup
    (1_u64 << 57) | 0x0000000000002000_u64,                            # fchmod
    (1_u64 << 57) | 0x0000000000004000_u64,                            # fchown
    (1_u64 << 57) | 0x0000000000080000_u64,                            # fstat
    (1_u64 << 57) | (0x0000000000000400_u64 | 0x0000000000800000_u64), # mkdirat
    (1_u64 << 57) | (0x0000000000000400_u64 | 0x0000000010000000_u64), # unlinkat
    (1_u64 << 57) | (0x0000000000000400_u64 | 0x0000000004000000_u64), # renameat source
    (1_u64 << 57) | (0x0000000000000400_u64 | 0x0000040000000000_u64), # renameat target
  ]

  # Rights of a handler that only reads.
  READ_RIGHTS = [
    (1_u64 << 57) | 0x0000000000000001_u64, # read
    (1_u64 << 57) | 0x0000000000000400_u64, # lookup
    (1_u64 << 57) | 0x0000000000080000_u64, # fstat
  ]

  # The rights for a `directory` directive of a graph process that serves
  # this API (use with `exact_rights: true`): `write` is what a handler
  # built with `write: true` needs, otherwise reading only.
  def self.directory_rights(write : Bool) : Array(::FreeBSD::Capsicum::Capability::Right)
    (write ? WRITE_RIGHTS : READ_RIGHTS).map { |bits| ::FreeBSD::Capsicum::Capability::Right.new(bits) }
  end

  # Matches names and paths against the allow-lists: an exact string, or a
  # pattern in which `*` stands for any run of letters, digits and `_` (variable
  # names) or of any character but `/` (files). An empty list allows nothing.
  module Allow
    def self.names?(list : Array(String), value : String) : Bool
      list.any? { |pattern| match?(pattern, value, "[A-Za-z0-9_]*") }
    end

    def self.files?(list : Array(String), value : String) : Bool
      list.any? { |pattern| match?(pattern, value, "[^/]*") }
    end

    private def self.match?(pattern : String, value : String, wild : String) : Bool
      return pattern == value unless pattern.includes?('*')
      source = pattern.split('*', remove_empty: false).map { |part| Regex.escape(part) }.join(wild)
      Regex.new("\\A#{source}\\z").matches?(value)
    end
  end

  # The handler of `Api`. Allows nothing until configured:
  #
  # - *variables*: the variable names it may read, set and delete, exact or
  #   with `*` (`"sshd_enable"`, `"*_enable"`, `"ifconfig_*"`).
  # - *files*: the files it may read, set and delete in, exact or with `*`
  #   inside one path component (`"/etc/rc.conf"`, `"/etc/rc.conf.d/*"`).
  #   `set`/`delete` with `service:` are the file `/etc/rc.conf.d/<service>`
  #   and need that path listed.
  # - *write*: `set` and `delete` (default false; a read-only handler also
  #   gets descriptors that can only read).
  # - *max_value*: the longest value `set` accepts.
  #
  # *etc* is a directory descriptor of the target's `/etc` and *local_etc*
  # one of its `/usr/local/etc` (optional). The handler works on its own
  # duplicates, limited to `READ_RIGHTS` or `WRITE_RIGHTS`: the caller's
  # descriptors are not changed and not closed. Nothing outside the two
  # directories is reachable, a symlink is never followed.
  class Server < Api::Handler
    DEFAULT_MAX_VALUE = 4096

    @roots : ::FreeBSD::RC::Conf::Roots
    @etc : Int32
    @local_etc : Int32?
    @closed = false
    @variable_limit = ::FreeBSD::Privsep::Allow(String).unrestricted
    @file_limit = ::FreeBSD::Privsep::Allow(String).unrestricted

    def initialize(etc : IO::FileDescriptor, local_etc : IO::FileDescriptor? = nil, *,
                   @variables : Array(String) = [] of String, @files : Array(String) = [] of String,
                   @write : Bool = false, @max_value : Int32 = DEFAULT_MAX_VALUE)
      rights = ::FreeBSD::Capsicum::Capability::Rights.new.add_raw(@write ? WRITE_RIGHTS : READ_RIGHTS)
      @etc = own(etc, rights)
      begin
        @local_etc = local_etc.try { |dir| own(dir, rights) }
      rescue ex
        LibC.close(@etc) # a refused second directory must not leave the first duplicate open
        raise ex
      end
      @roots = ::FreeBSD::RC::Conf::Roots.new(@etc, @local_etc)
    end

    # A handler on the `Capsicum::Directory` handles of `directory` directives
    # (their descriptors are borrowed, the handler duplicates them).
    def self.from(etc : ::FreeBSD::Capsicum::Directory, local_etc : ::FreeBSD::Capsicum::Directory? = nil, **options) : self
      new(IO::FileDescriptor.new(etc.fd, close_on_finalize: false),
        local_etc.try { |dir| IO::FileDescriptor.new(dir.fd, close_on_finalize: false) }, **options)
    end

    # Closes the descriptors the handler holds (once).
    def close : Nil
      return if @closed
      @closed = true
      LibC.close(@etc)
      @local_etc.try { |dir| LibC.close(dir) }
    end

    # A handler serves one connection (its narrowing is per connection), so
    # its duplicated descriptors go with that connection. A directory
    # descriptor that outlives the client would also make every later
    # `jail_attach` of the process fail.
    protected def on_edge_closed(edge : ::FreeBSD::Privsep::Edge) : Nil
      close
    end

    def get(name : String, file : String?) : String?
      path = check_file(file || ::FreeBSD::RC::Conf::DEFAULT_FILE)
      check_variable(name)
      guarded { ::FreeBSD::RC::Conf.get(name, path, @roots) }
    end

    def set(name : String, value : String, file : String?, service : String?) : Bool
      deny!("write", "set") unless @write
      path = target(file, service)
      check_variable(name)
      raise Api::Invalid.new(reason: "value is longer than #{@max_value} bytes") if value.bytesize > @max_value
      guarded { ::FreeBSD::RC::Conf.set(name, value, path, @roots, service) }
    end

    def delete(name : String, file : String?, service : String?) : Bool
      deny!("write", "delete") unless @write
      path = target(file, service)
      check_variable(name)
      guarded { ::FreeBSD::RC::Conf.delete(name, path, @roots, service) }
    end

    def enabled(service : String) : Bool
      guarded do
        check_variable(::FreeBSD::RC::Conf.rcvar(service))
        ::FreeBSD::RC::Conf.enabled?(service, @roots)
      end
    end

    def load(service : String?) : Hash(String, String)
      vars = guarded { ::FreeBSD::RC::Conf.load(@roots, service) }
      vars.select { |name, _| variable_allowed?(name) }
    end

    def limit_variables(names : ::FreeBSD::Privsep::NameList) : Nil
      names.names.each do |name|
        raise Api::NotCapable.new(reason: "variable #{name.inspect} is not allowed by the configuration") unless Allow.names?(@variables, name)
      end
      @variable_limit.narrow!(names.names)
    rescue ex : ::FreeBSD::Privsep::NotCapableError
      raise Api::NotCapable.new(reason: ex.message || "limit")
    end

    def limit_files(files : ::FreeBSD::Privsep::NameList) : Nil
      files.names.each do |file|
        path = begin
          "/" + ::FreeBSD::SafeFS.components(file).join('/')
        rescue ex : ::FreeBSD::SafeFS::Error
          raise Api::Invalid.new(reason: ex.message || "invalid path")
        end
        raise Api::NotCapable.new(reason: "file #{path.inspect} is not allowed by the configuration") unless Allow.files?(@files, path)
      end
      @file_limit.narrow!(files.names.map { |file| "/" + ::FreeBSD::SafeFS.components(file).join('/') })
    rescue ex : ::FreeBSD::Privsep::NotCapableError
      raise Api::NotCapable.new(reason: ex.message || "limit")
    end

    private def deny!(what : String, name : String) : NoReturn
      raise Api::Denied.new(what: what, name: name)
    end

    private def variable_allowed?(name : String) : Bool
      Allow.names?(@variables, name) && @variable_limit.allows?(name)
    end

    private def check_variable(name : String) : Nil
      deny!("variable", name) unless variable_allowed?(name)
    end

    # The normalized absolute path of *file*, when the allow-list has it.
    private def check_file(file : String) : String
      path = guarded { "/" + ::FreeBSD::SafeFS.components(file).join('/') }
      deny!("file", path) unless Allow.files?(@files, path) && @file_limit.allows?(path)
      path
    end

    # The file of a `set`/`delete`: with *service* `/etc/rc.conf.d/<service>`.
    private def target(file : String?, service : String?) : String
      if service
        guarded { ::FreeBSD::RC::Conf.check_service(service) }
        check_file(::File.join("/etc", ::FreeBSD::RC::Conf::CONF_D, service))
      else
        check_file(file || ::FreeBSD::RC::Conf::DEFAULT_FILE)
      end
    end

    private def guarded(& : -> T) : T forall T
      yield
    rescue ex : ::FreeBSD::RC::InvalidNameError | ::FreeBSD::SafeFS::PathError
      raise Api::Invalid.new(reason: ex.message || "invalid name")
    rescue ex : ::FreeBSD::SafeFS::Error
      raise Api::Failed.new(reason: ex.message || "file system error")
    end

    # A limited duplicate of the directory *io*.
    private def own(io : IO::FileDescriptor, rights : ::FreeBSD::Capsicum::Capability::Rights) : Int32
      stat = uninitialized LibC::Stat
      raise ArgumentError.new("not a directory descriptor") if LibC.fstat(io.fd, pointerof(stat)) != 0 || !::FreeBSD::SafeFS.directory?(stat)
      copy = ::FreeBSD::Privsep.dup_fd(io.fd)
      begin
        rights.apply_to(copy)
      rescue ex
        LibC.close(copy)
        raise ex
      end
      copy
    end
  end
end
