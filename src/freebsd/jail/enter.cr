module FreeBSD::Jail
  @@entered : Handle? = nil

  # Creates jail `name` from the DSL (see `Spec`) and moves the *current*
  # process into it (`jail_attach_jd(2)`). This is irreversible.
  #
  # The jail is created with an owning descriptor that stays open
  # (close-on-exec) for the rest of the process's life. When the process
  # exits, the jail and anything still running in it are removed. This is
  # what the `jail` directive of `FreeBSD::Sandbox.define` uses, so every
  # sandboxed process gets its own jail that lives exactly as long as the
  # process does.
  #
  # ```
  # FreeBSD::Jail.enter "worker" do
  #   path "/jails/worker"
  #   ip4 :disable
  # end
  # System.hostname # => the jail's hostname
  # ```
  def self.enter(name : String, &) : Handle
    spec = Spec.new(name)
    with spec yield spec
    handle = spec.create(owning: true)
    begin
      handle.attach!
    rescue ex
      handle.close
      raise ex
    end
    @@entered = handle
  end

  # Moves the current process into the existing jail `name` or `jid`.
  # Irreversible. Raises `NotFoundError` if there is no such jail.
  def self.enter(key : String | Int) : Handle
    handle = find!(key)
    handle.attach!
    @@entered = handle
  end

  # The jail this process entered with `Jail.enter` (or the `jail` sandbox
  # directive), if any.
  def self.entered : Handle?
    @@entered
  end
end
