require "./api"
require "./policy"
require "../../net"
require "../../kld"
require "../../netgraph"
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
  #   description_prefix: "hosting:", owner: /[a-z][a-z0-9-]{0,30}/, max_taps: 64,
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
          if ng = @policy.ng_bridge
            ::FreeBSD::Netgraph::Bridge.find(ng) || ::FreeBSD::Netgraph::Bridge.create(ng)
          end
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
                private_port(bridge, current)
                next current
              end
            end
          end
          create_tap(bridge, tag)
        end
      end
    end

    private def create_tap(bridge : ::FreeBSD::Net::Interface, tag : String) : String
      raise Api::LimitExceeded.new(limit: "taps") if owned_taps >= @policy.max_taps
      created = ::FreeBSD::Net.create(:tap) { description tag }
      begin
        bridge.add_member(created)
        private_port(bridge, created.name)
      rescue ex
        created.destroy rescue nil
        raise ex
      end
      created.name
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
          if @policy.private_ports?
            ::FreeBSD::Net.interface?(@policy.bridge!).try { |bridge| unbind(bridge, tap) }
          end
          iface.destroy
        end
      end
      nil
    end

    def bind_tap(owner : String, tap : String, mac : String, address : String) : Nil
      bridge_name = @policy.bridge!
      raise Api::Denied.new(reason: "private ports are off") unless @policy.private_ports?
      owner = @policy.owner!(owner)
      tap = tap.starts_with?("epair") ? @policy.epair!(tap) : @policy.tap!(tap)
      mac = @policy.mac!(mac)
      address = @policy.address!(address)
      tag = @policy.description(owner)
      @lock.synchronize do
        guarded("bind_tap") do
          bridge = ::FreeBSD::Net.interface?(bridge_name) || raise Api::Failed.new(operation: "bind_tap")
          iface = ::FreeBSD::Net.interface?(tap)
          raise Api::Denied.new(reason: "not owned") unless iface && {"tap", "epair"}.includes?(iface.kind) && iface.description == tag
          raise Api::Denied.new(reason: "not a member") unless bridge.members.includes?(tap)
          check_free(bridge, tap, mac, address)
          unbind(bridge, tap)
          private_port(bridge, tap)
          bridge.add_static_address(tap, mac)
          jail_side_mac(iface, mac)
          begin
            ::FreeBSD::Net.add_neighbor(address, mac, bridge, replace: true)
          rescue ex
            bridge.delete_address(mac) rescue nil
            raise ex
          end
        end
      end
      nil
    end

    def epair(owner : String, current : String) : String
      bridge_name = @policy.bridge!
      owner = @policy.owner!(owner)
      current = @policy.epair!(current) unless current.empty?
      tag = @policy.description(owner)
      @lock.synchronize do
        guarded("epair") do
          bridge = ::FreeBSD::Net.interface?(bridge_name) || raise Api::Failed.new(operation: "epair")
          if !current.empty? && (existing = ::FreeBSD::Net.interface?(current)) && existing.kind == "epair" && existing.description == tag
            bridge.add_member(existing) unless bridge.members.includes?(current)
            private_port(bridge, current)
            next current
          end
          create_epair(bridge, tag)
        end
      end
    end

    def destroy_epair(owner : String, epair : String) : Nil
      @policy.bridge!
      owner = @policy.owner!(owner)
      epair = @policy.epair!(epair)
      tag = @policy.description(owner)
      @lock.synchronize do
        guarded("destroy_epair") do
          iface = ::FreeBSD::Net.interface?(epair) || next
          raise Api::Denied.new(reason: "not owned") unless iface.kind == "epair" && iface.description == tag
          ::FreeBSD::Net.interface?(@policy.bridge!).try { |bridge| unbind(bridge, epair) } if @policy.private_ports?
          iface.destroy
        end
      end
      nil
    end

    def eiface(owner : String, current : String) : String
      @policy.bridge!
      ng = @policy.ng_bridge!
      owner = @policy.owner!(owner)
      current = @policy.eiface!(current) unless current.empty?
      tag = @policy.description(owner)
      @lock.synchronize do
        guarded("eiface") do
          bridge = ::FreeBSD::Netgraph::Bridge.find(ng) || raise Api::Failed.new(operation: "eiface")
          if !current.empty? && bridge.eifaces.includes?(current) && ::FreeBSD::Net.interface?(current).try(&.description) == tag
            next current
          end
          create_eiface(bridge, tag)
        end
      end
    end

    def destroy_eiface(owner : String, eiface : String) : Nil
      ng = @policy.ng_bridge!
      owner = @policy.owner!(owner)
      eiface = @policy.eiface!(eiface)
      tag = @policy.description(owner)
      @lock.synchronize do
        guarded("destroy_eiface") do
          bridge = ::FreeBSD::Netgraph::Bridge.find(ng) || next
          next unless bridge.eifaces.includes?(eiface)
          raise Api::Denied.new(reason: "not owned") unless ::FreeBSD::Net.interface?(eiface).try(&.description) == tag
          bridge.remove_eiface(eiface)
        end
      end
      nil
    end

    def bridge_up : Bool
      bridge_name = @policy.bridge!
      guarded("bridge_up") { ::FreeBSD::Net.interface?(bridge_name).try(&.up?) || false }
    end

    private def create_epair(bridge : ::FreeBSD::Net::Interface, tag : String) : String
      raise Api::LimitExceeded.new(limit: "epairs") if owned_epairs >= @policy.max_epairs
      host, jail = ::FreeBSD::Net.epair
      begin
        {host, jail}.each { |side| side.update { description tag; mtu bridge.mtu } }
        bridge.add_member(host)
        private_port(bridge, host.name)
      rescue ex
        host.destroy rescue nil
        raise ex
      end
      host.name
    end

    private def create_eiface(bridge : ::FreeBSD::Netgraph::Bridge, tag : String) : String
      raise Api::LimitExceeded.new(limit: "eifaces") if owned_eifaces(bridge) >= @policy.max_eifaces
      name = bridge.add_eiface
      begin
        iface = ::FreeBSD::Net.interface(name)
        mtu = ::FreeBSD::Net.interface?(@policy.bridge!).try(&.mtu)
        iface.update { description tag }
        iface.mtu = mtu if mtu
      rescue ex
        bridge.remove_eiface(name) rescue nil
        raise ex
      end
      name
    end

    # The jail side of an epair takes the bound MAC (it is out of reach once
    # it is in a jail, then nothing happens).
    private def jail_side_mac(iface : ::FreeBSD::Net::Interface, wanted : String) : Nil
      return unless iface.kind == "epair"
      ::FreeBSD::Net.interface?(iface.name.rchop('a') + "b").try(&.update { mac wanted })
    end

    private def owned_epairs : Int32
      prefix = @policy.description_prefix
      ::FreeBSD::Net.interfaces.count do |iface|
        iface.kind == "epair" && iface.name.ends_with?('a') && (desc = iface.description) && !desc.empty? && desc.starts_with?(prefix)
      end
    end

    private def owned_eifaces(bridge : ::FreeBSD::Netgraph::Bridge) : Int32
      bridge.eifaces.count do |name|
        desc = ::FreeBSD::Net.interface?(name).try(&.description)
        !desc.nil? && !desc.empty? && desc.starts_with?(@policy.description_prefix)
      end
    end

    # Denied when *mac* or *address* is bound to something other than *tap*:
    # a static bridge entry for the MAC on another member, or a permanent
    # neighbor entry for the address with another MAC. What the kernel only
    # learned (a bridge entry on any member, an ARP entry, also an incomplete
    # one) is no binding: it is dropped, so a guest's own traffic from before
    # the binding, or another guest's single frame with its MAC, neither
    # blocks nor survives it.
    private def check_free(bridge : ::FreeBSD::Net::Interface, tap : String, mac : String, address : String) : Nil
      entries = bridge.bridge_addresses
      mine = entries.select { |entry| entry.static && entry.member == tap }.map(&.mac.to_s)
      raise Api::Denied.new(reason: "mac in use") if entries.any? { |entry| entry.static && entry.member != tap && entry.mac.to_s == mac }
      neighbors = ::FreeBSD::Net.neighbors(family: :inet, interface: bridge).select { |entry| entry.address == address }
      taken = neighbors.any? do |entry|
        entry.permanent? && (other = entry.mac) && other.to_s != mac && !mine.includes?(other.to_s)
      end
      raise Api::Denied.new(reason: "address in use") if taken
      drop_learned(bridge, mac, address, entries, neighbors)
    end

    private def drop_learned(bridge : ::FreeBSD::Net::Interface, mac : String, address : String,
                             entries : Array(::FreeBSD::Net::BridgeAddress), neighbors : Array(::FreeBSD::Net::Neighbor)) : Nil
      bridge.delete_address(mac) rescue nil if entries.any? { |entry| !entry.static && entry.mac.to_s == mac }
      ::FreeBSD::Net.delete_neighbor(address, bridge) rescue nil if neighbors.any? { |entry| !entry.permanent? }
    end

    # Makes *tap* a private port when the policy asks for it.
    private def private_port(bridge : ::FreeBSD::Net::Interface, tap : String) : Nil
      bridge.configure_member(tap, private_port: true) if @policy.private_ports?
    end

    # Removes the static entries of *tap* and the neighbor entries that name
    # their MACs; entries already gone are not an error.
    private def unbind(bridge : ::FreeBSD::Net::Interface, tap : String) : Nil
      macs = bridge.bridge_addresses.select { |entry| entry.static && entry.member == tap }.map(&.mac.to_s)
      return if macs.empty?
      ::FreeBSD::Net.neighbors(interface: bridge).each do |entry|
        next unless (mac = entry.mac) && macs.includes?(mac.to_s)
        ::FreeBSD::Net.delete_neighbor(entry.address, bridge) rescue nil
      end
      macs.each { |mac| bridge.delete_address(mac) rescue nil }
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
