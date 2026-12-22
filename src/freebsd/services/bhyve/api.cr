require "../../privsep"
require "../../nvlist"

module FreeBSD::Services::Bhyve
  # What a client asks to run. The service builds the bhyve spec itself from
  # this and its `Policy`: the disk, the console, the firmware and every
  # other option are never the client's. *memory* is a size string
  # (`"2G"`), *mac* `aa:bb:cc:dd:ee:ff`, *tap* the interface the guest's NIC
  # uses (it must carry this guest's description and be on the bridge).
  record Machine, name : String, cpus : Int32, memory : String, mac : String, tap : String do
    include ::FreeBSD::Privsep::Fields
  end

  # A guest that runs.
  record Running, name : String, pid : Int64 do
    include ::FreeBSD::Privsep::Fields
  end

  # The API of the bhyve service (`FreeBSD::Services::Bhyve::Api`; its
  # generated `Client` is the typed client).
  FreeBSD::Privsep.service Api do
    # Starts the guest; returns once bhyve was started. *seed* is a
    # descriptor of the seed image (a cdrom); the service copies it into its
    # own directory and never opens a client path. A VM left behind by a killed
    # bhyve is destroyed first. The guest is supervised (a reboot starts it
    # again) until it stops for good.
    rpc start(machine : Machine, seed : IO::FileDescriptor), timeout: 1.minute
    # The host end of the guest's serial console (`/dev/nmdm-<name>B`), opened
    # non-blocking and raw. Callable before `start` (opening it creates the
    # pair).
    rpc console(name : String), returns: IO::FileDescriptor
    # Stops the guest: ACPI power button, and after *timeout_seconds* (with
    # *force*) power off, then kill. True when it is not running any more.
    rpc stop(name : String, timeout_seconds : Int32, force : Bool), returns: Bool, timeout: 11.minutes
    # Removes what is left of a guest (the VM in vmm(4), the seed copy); does
    # nothing while the guest runs or starts.
    rpc destroy(name : String)
    # Stops every guest (with force after the policy's shutdown time).
    rpc shutdown_all, timeout: 2.minutes
    # The guests that run, including those adopted after the service restarted.
    rpc running, returns: Array(Running)

    # The guest was started (again after a reboot).
    event started(name : String, pid : Int64)
    # The guest stopped for good; *reason* is `Bhyve::ExitReason#to_s` or
    # `"failed: …"`.
    event stopped(name : String, reason : String)

    # The request breaks the policy or is malformed. *reason* is readable and
    # specific ("cpus out of range (1..64)", "tap0 is not the tap of t1").
    error Invalid, reason : String, benign: true
    # Any other failure; the details stay in the service's log.
    error Failed, operation : String, benign: true
  end
end
