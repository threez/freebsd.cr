require "../spec_helper"
require "../../src/freebsd/procctl"

# Runs *block* in a forked child (the controls below are per process and
# some, like no_new_privs, cannot be undone).
def procctl_child(&block : ->) : Nil
  in_sandbox_child(&block)
end
