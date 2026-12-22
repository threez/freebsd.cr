require "./api"
require "./policy"
require "../../pf"
require "../../kld"
require "../../rc"

module FreeBSD::Services::PF
  # The pf service: wraps `FreeBSD::PF` (`load`, `anchor_called?`, `enable`),
  # `FreeBSD::Kld` and `FreeBSD::RC::Conf`. It runs as a root process without
  # `cap_enter` (`/dev/pf` is open to root only). Every request is validated
  # by the `Policy` before pf is touched; the client never supplies rule
  # text, only forwards.
  #
  # ```
  # policy = FreeBSD::Services::PF::Policy.new(anchor: "fbsd-hv", uplink: "em0", bridge: "vmswitch",
  #   network: "10.77.0.0/24", gateway: "10.77.0.1", max_forwards: 1024,
  #   reserved_ports: {22 => "used by SSH", 53 => "used by DNS"},
  #   guest_ports: {"tcp" => [53], "udp" => [53, 67, 123]}, nat_out: true, icmp_to_host: true, isolate_host: true)
  # server = FreeBSD::Services::PF::Server.new(policy)
  # ```
  class Server < Api::Handler
    getter policy : Policy

    def initialize(@policy : Policy = Policy.new)
      @lock = Mutex.new # one transaction at a time: concurrent loads get EBUSY
    end

    def prepare : Bool
      anchor = @policy.anchor!
      @lock.synchronize do
        guarded("prepare") do
          ::FreeBSD::Kld.ensure_loaded("pf")
          ::FreeBSD::RC::Conf.set("pf_enable", "YES")
          conf = @policy.main_conf
          if File.info?(conf, follow_symlinks: false).nil?
            File.write(conf, @policy.main_conf_text, perm: 0o644)
            ::FreeBSD::PF.load(@policy.main_definition, anchor: "")
          elsif ours?(conf)
            # Written by an earlier run, but pf may not run yet (first
            # pf_enable, no reboot): load it so enabling pf does not start
            # with an empty main rule set.
            ::FreeBSD::PF.load(@policy.main_definition, anchor: "")
          end
          ::FreeBSD::PF.enable
          ::FreeBSD::PF.anchor_called?(anchor)
        end
      end
    end

    private def ours?(conf : String) : Bool
      info = File.info?(conf, follow_symlinks: false)
      !info.nil? && info.file? && File.read(conf) == @policy.main_conf_text
    end

    def forwards(forwards : Array(Forward)) : Nil
      anchor = @policy.anchor!
      forwards = @policy.check!(forwards)
      definition = @policy.definition(forwards)
      @lock.synchronize do
        guarded("forwards") { ::FreeBSD::PF.load(definition, anchor: anchor) }
      end
      nil
    end

    private def guarded(operation : String, &)
      yield
    rescue ex : Api::Denied | Api::Invalid | Api::LimitExceeded | Api::Failed
      raise ex
    rescue ex
      STDERR.puts "pf service: #{operation}: #{ex.class}: #{ex.message}"
      raise Api::Failed.new(operation: operation)
    end
  end
end
