require "../../privsep"
require "../../nvlist"

module FreeBSD::Services::Console
  # The API of the console service (`FreeBSD::Services::Console::Api`; its
  # generated `Client` is the typed client). The service reads what a guest
  # prints (untrusted bytes) from a descriptor the client hands over, keeps
  # the last bytes in a ring buffer, copies everything to a log descriptor
  # and streams it as events. It needs no files and no network.
  FreeBSD::Privsep.service Api do
    # Starts capturing *device* (read and write) under *name*, replacing a
    # capture of that name; *log* gets a copy of every byte. The service keeps
    # its own copies of both descriptors.
    rpc attach(name : String, device : IO::FileDescriptor, log : IO::FileDescriptor)
    # Stops reading; the history stays until the next `attach` or `forget`.
    rpc stop(name : String)
    # Stops the capture and drops its history; a missing name is not an error.
    rpc forget(name : String)
    # Writes *text* to the console as given (`"\r"` is Enter).
    rpc type(name : String, text : String)
    # Logs in: only at a `login:` prompt, types *user*, waits for `Password:`
    # and types *password*.
    rpc login(name : String, user : String, password : String), timeout: 30.seconds
    # The ring buffer, raw (replay it to a viewer that opens the console).
    rpc history(name : String), returns: Bytes
    # The history without escape sequences, right-trimmed, the last *max_chars*
    # characters.
    rpc text(name : String, max_chars : Int32), returns: String

    # Output arrived on the console.
    event output(name : String, data : Bytes)
    # The guest end went away; only for the capture that is current under
    # that name.
    event closed(name : String)

    # No capture of that name (or it is stopped or closed).
    error NotAttached, text : String, benign: true
    # The request is refused: a limit, a bad name, or a login that cannot
    # proceed; *text* is readable and quotes no client input.
    error Refused, text : String, benign: true
  end
end
