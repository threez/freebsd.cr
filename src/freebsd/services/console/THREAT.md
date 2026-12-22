# services/console: security notes

Part of the library-wide [threat model and review](../../../../THREAT.md). Usage is in the [README](README.md).

## Threat

The guest controls the bytes on the console: escape sequences meant for a terminal emulator, enormous output, prompts that look like a login. The client is less trusted than the service and may try many consoles or large inputs.

## Controls

- Runs in capability mode with no files and no network; the only resources are the descriptors the client passes.
- The ring buffer is fixed (`history`, at most 64 MiB), so a chatty guest costs bounded memory. Reads are 4 KiB at a time; each chunk is copied to the log, the ring and the event.
- The log is best effort: a failing log is dropped and the capture continues.
- `text` strips terminal escape sequences in the service (CSI, OSC, lone ESC, control characters) and scrubs invalid UTF-8 before anything leaves; `history` is raw by design and documented as such.
- `max_consoles`, `max_type` (typed bytes and login fields), and console name validation (a whole-match pattern; the name is never a path).
- `login` refuses unless the output ends at a login prompt, waits a bounded time, and passes the password only to the device; it is never logged or echoed in an error.
- The service keeps its own copies of received descriptors and closes them on `stop`, `forget`, replace and when the client edge goes away.

## Residual risks

### CON-1 A guest can print a login prompt
- Severity: low
- Status: accepted
- Impact: `login` types the credentials into whatever the console prints a `login:` / `Password:` prompt for, including a guest program faking one. The password goes to that guest's console; it is the credential for that guest.
