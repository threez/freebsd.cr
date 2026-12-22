require "./api"
require "./policy"
require "../../net"
require "../../kld"
require "../../sysctl"

module FreeBSD::Services::Switch
  # The switch service: wraps `FreeBSD::Net` (bridge, tap, description),
  # `FreeBSD::Kld` and `FreeBSD::Sysctl`. It runs as a root process without
  # `cap_enter` (kldload, sysctl writes and interface cloning need rights a
  # sandbox does not have). Every request is validated by the `Policy` before
  # an interface is touched; a tap is only changed or destroyed when it
  # carries the owner's description.
  #
  # ```
  # policy = FreeBSD::Services::Switch::Policy.new(bridge: "vmswitch", address: "10.77.0.1/24",
  #   description_prefix: "fbsd-hv:", owner: /[a-z][a-z0-9-]{0,30}/, max_taps: 64,
  #   modules: %w[vmm if_bridge if_tap nmdm], sysctls: {"net.link.tap.up_on_open" => 1})
  # server = FreeBSD::Services::Switch::Server.new(policy)
  # ```
  class Server < Api::Handler
    getter policy : Policy

    def initialize(@policy : Policy = Policy.new)
      @lock = Mutex.new
    end

    def prepare : Bool
      bridge_name = @policy.bridge!
      @lock.synchronize do
        guarded("prepare") do
          @policy.modules.each { |name| ::FreeBSD::Kld.ensure_loaded(name) }
          @policy.sysctls.each { |key, value| ::FreeBSD::Sysctl.set(key, value) }
          bridge = ::FreeBSD::Net.interface?(bridge_name)
          created = bridge.nil?
          bridge ||= ::FreeBSD::Net.create(:bridge) { name bridge_name }
          if address = @policy.address
            wanted = ::FreeBSD::Net::IPAddress.parse(address)
            bridge.add_address(wanted) unless bridge.addresses.any? { |have| have == wanted }
          end
          bridge.up unless bridge.up?
          created
        end
      end
    end

    def tap(owner : String, current : String) : String
      bridge_name = @policy.bridge!
      owner = @policy.owner!(owner)
      current = @policy.tap!(current) unless current.empty?
      tag = @policy.description(owner)
      @lock.synchronize do
        guarded("tap") do
          bridge = ::FreeBSD::Net.interface?(bridge_name) || raise Api::Failed.new(operation: "tap")
          unless current.empty?
            if existing = ::FreeBSD::Net.interface?(current)
              if existing.kind == "tap" && existing.description == tag
                bridge.add_member(existing) unless bridge.members.includes?(current)
                next current
              end
            end
          end
          raise Api::LimitExceeded.new(limit: "taps") if owned_taps >= @policy.max_taps
          created = ::FreeBSD::Net.create(:tap) { description tag }
          begin
            bridge.add_member(created)
          rescue ex
            created.destroy rescue nil
            raise ex
          end
          created.name
        end
      end
    end

    def destroy_tap(owner : String, tap : String) : Nil
      @policy.bridge!
      owner = @policy.owner!(owner)
      tap = @policy.tap!(tap)
      tag = @policy.description(owner)
      @lock.synchronize do
        guarded("destroy_tap") do
          iface = ::FreeBSD::Net.interface?(tap) || next
          raise Api::Denied.new(reason: "not owned") unless iface.kind == "tap" && iface.description == tag
          iface.destroy
        end
      end
      nil
    end

    def bridge_up : Bool
      bridge_name = @policy.bridge!
      guarded("bridge_up") { ::FreeBSD::Net.interface?(bridge_name).try(&.up?) || false }
    end

    # Taps that carry any description of this service.
    private def owned_taps : Int32
      prefix = @policy.description_prefix
      ::FreeBSD::Net.interfaces.count do |iface|
        iface.kind == "tap" && (desc = iface.description) && !desc.empty? && desc.starts_with?(prefix)
      end
    end

    private def guarded(operation : String, &)
      yield
    rescue ex : Api::Denied | Api::Invalid | Api::LimitExceeded | Api::Failed
      raise ex
    rescue ex
      STDERR.puts "switch service: #{operation}: #{ex.class}: #{ex.message}"
      raise Api::Failed.new(operation: operation)
    end
  end
end
