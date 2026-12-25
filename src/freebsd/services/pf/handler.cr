require "./api"
require "./policy"
require "../../pf"
require "../../kld"
require "../../rc"
require "../../safe_fs"

module FreeBSD::Services::PF
  # The pf service: wraps `FreeBSD::PF` (`load`, `anchor_called?`, `enable`),
  # `FreeBSD::Kld` and `FreeBSD::RC::Conf`. It runs as a root process without
  # `cap_enter` (`/dev/pf` is open to root only). Every request is validated
  # by the `Policy` before pf is touched; the client never supplies rule
  # text, only forwards.
  #
  # ```
  # policy = FreeBSD::Services::PF::Policy.new(anchor: "hosting", uplink: "em0", bridge: "vmswitch",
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
            write_conf(conf)
            ::FreeBSD::PF.load(@policy.main_definition, anchor: "")
            apply_reassemble
          elsif ours?(conf)
            # Written by this or an earlier version, but pf may not run yet
            # (first pf_enable, no reboot): load it so enabling pf does not
            # start with an empty main rule set. An older text (without the
            # reassemble line) is brought up to date.
            write_conf(conf) unless File.read(conf) == @policy.main_conf_text
            ::FreeBSD::PF.load(@policy.main_definition, anchor: "")
            apply_reassemble
          else
            call_anchor(conf, anchor)
            operator_hints(conf)
          end
          ::FreeBSD::PF.enable
          ::FreeBSD::PF.anchor_called?(anchor)
        end
      end
    end

    # The operator's own main rule set must call the anchor: add what is missing
    # when the policy allows it, else say so.
    private def call_anchor(conf : String, anchor : String) : Nil
      if @policy.edit_main_conf?
        added = ::FreeBSD::PF::Conf.ensure_anchor(anchor, path: conf)
        # In the file, but not in the kernel: pf has not run since boot.
        ::FreeBSD::PF::Conf.load(conf) unless added || ::FreeBSD::PF.anchor_called?(anchor)
      else
        text = ::FreeBSD::SafeFS.read_file(nil, conf) || return
        ::FreeBSD::PF::Conf.new(text).missing(anchor).each do |call|
          STDERR.puts "pf service: #{conf} is not the service's own: add `#{call.keyword} \"#{anchor}\"` to it"
        end
      end
    rescue ex : ::FreeBSD::SafeFS::Error | ::FreeBSD::PF::InvalidError
      raise ex if @policy.edit_main_conf?
      STDERR.puts "pf service: #{conf} is not the service's own and cannot be read: #{ex.message}"
    end

    # What else a main rule set that is not the service's own lacks.
    private def operator_hints(conf : String) : Nil
      if @policy.reassemble?
        STDERR.puts "pf service: #{conf} is not the service's own: add `set reassemble yes` to it, " \
                    "or large fragmented packets from guests are lost"
      end
      if @policy.block_tap_frames?
        STDERR.puts "pf service: #{conf} is not the service's own: add `ether block in quick on tap` to it, " \
                    "or a guest's broadcast frames reach the host around the bridge rules"
      end
    end

    private def ours?(conf : String) : Bool
      info = File.info?(conf, follow_symlinks: false)
      !info.nil? && info.file? && @policy.main_conf_texts.includes?(File.read(conf))
    end

    # The main rule set, replaced atomically (temporary file and rename), so
    # pf.conf is never half written; a symlink as the last component is refused.
    private def write_conf(conf : String) : Nil
      ::FreeBSD::SafeFS.write_file(nil, conf, @policy.main_conf_text, mode: 0o644)
    end

    private def apply_reassemble : Nil
      ::FreeBSD::PF.set_reassemble(@policy.reassemble?)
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

    def rules(forwards : Array(Forward), guests : Array(Guest)) : Nil
      anchor = @policy.anchor!
      forwards = @policy.check!(forwards)
      guests = @policy.check_guests!(guests)
      definition = @policy.definition(forwards, guests)
      @lock.synchronize do
        guarded("rules") { ::FreeBSD::PF.load(definition, anchor: anchor) }
      end
      nil
    end

    def apply(forwards : Array(Forward), guests : Array(Guest), ingress : Array(Ingress), binats : Array(Binat)) : Nil
      anchor = @policy.anchor!
      forwards = @policy.check!(forwards)
      guests = @policy.check_guests!(guests)
      @policy.check_jail_rules!(ingress, binats)
      definition = @policy.definition(forwards, guests, ingress, binats)
      @lock.synchronize do
        guarded("apply") { ::FreeBSD::PF.load(definition, anchor: anchor) }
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
