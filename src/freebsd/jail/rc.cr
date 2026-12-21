require "../rc"
require "./handle"
require "./process"

# Bridge between `FreeBSD::RC` and `FreeBSD::Jail`: `Service.new(name, jail: handle)`
# runs the script inside the jail. Only there after `require "freebsd/jail/rc"` (or `freebsd/jail/all`);
# `freebsd/rc` alone does not load the jail module.
class FreeBSD::Jail::Handle
  include FreeBSD::RC::Target

  def run_script(command : String, args : Array(String), env : Hash(String, String),
                 output : IO, error : IO) : ::Process::Status
    run(command, args, env: env, clear_env: true, output: output, error: error)
  end
end
