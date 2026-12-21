require "../net"
require "./handle"
require "./spec"

# vnet networking for jails (`Spec#vnet_interface`, `#route`, `Handle#in_vnet`). Opt-in: `require "freebsd/jail/net"`.
class FreeBSD::Jail::Spec
  # Interfaces moved into the jail's vnet, with their settings there.
  @vnet_interfaces = [] of {String, Net::Spec}
  @loopback = false
  @routes = Net::Routes.new

  # Moves `interface` (a name or `FreeBSD::Net::Interface`, typically one
  # side of an epair) into the jail's vnet right after it is created and
  # applies the block's settings there (see `FreeBSD::Net::Spec`). Implies
  # `vnet`. When the jail is removed, the interface returns to the host.
  #
  # ```
  # host_side, jail_side = FreeBSD::Net.epair
  # host_side.update { address "192.0.2.1/24"; up }
  # FreeBSD::Jail.create "web" do
  #   path "/jails/web"
  #   loopback
  #   vnet_interface jail_side do
  #     address "192.0.2.2/24"
  #     up
  #   end
  #   default_route "192.0.2.1"
  # end
  # ```
  def vnet_interface(interface : String | Net::Interface, &) : self
    spec = Net::Spec.new
    with spec yield spec
    @vnet_interfaces << {interface.to_s, spec}
    self
  end

  # :ditto:
  def vnet_interface(interface : String | Net::Interface) : self
    vnet_interface(interface) { }
  end

  # Brings up the jail's lo0 with 127.0.0.1/8 and ::1/128 (a new vnet
  # starts with lo0 down). Implies `vnet`.
  def loopback(value : Bool = true) : self
    @loopback = value
    self
  end

  # Adds a route inside the jail's vnet (see `FreeBSD::Net::Routes`),
  # after its interfaces are set up: `route "10.0.0.0/8", via:
  # "192.0.2.254"`, `route "198.51.100.0/24", interface: "epair0b"`.
  # Implies `vnet`.
  def route(destination : String, via : String? = nil, *, interface : String | Net::Interface? = nil,
            fib : Int? = nil, mtu : Int? = nil) : self
    @routes.route(destination, via, interface: interface, fib: fib, mtu: mtu)
    self
  end

  # The default route inside the jail's vnet (`defaultrouter` in rc.conf),
  # IPv6 when the gateway is. Implies `vnet`.
  def default_route(gateway : String, *, interface : String | Net::Interface? = nil, fib : Int? = nil) : self
    @routes.default(gateway, interface: interface, fib: fib)
    self
  end

  # Declares routes inside the jail's vnet with the `FreeBSD::Net::Routes`
  # DSL (`default`, `route`, `blackhole`, `reject`). Implies `vnet`.
  def routes(&) : self
    with @routes yield @routes
    self
  end

  # The interfaces declared with `vnet_interface`, by name.
  def vnet_interfaces : Array(String)
    @vnet_interfaces.map(&.[0])
  end

  # The routes declared with `route`, `default_route` and `routes`.
  def route_entries : Array(Net::Routes::Entry)
    @routes.entries
  end

  private def vnet_setup? : Bool
    @loopback || !@vnet_interfaces.empty? || !@routes.empty?
  end

  # The parameters to create the jail with: `vnet` is added when the
  # spec configures the jail's network stack.
  private def creation_params : Array({String, String?})
    pairs = previous_def
    if vnet_setup? && !has_key?("vnet")
      pairs << {"vnet", Jail.param_value(Sys::New)}
    end
    pairs
  end

  # Moves the interfaces in and configures lo0, the interfaces and the
  # routes inside the new jail's vnet; removes the jail if that fails.
  private def apply_vnet(handle : Handle) : Nil
    return unless vnet_setup?
    @vnet_interfaces.each { |(name, _)| Net.interface(name).move_to(handle.jid) }
    Net.in_vnet(handle.jid) do
      if @loopback
        Net.interface("lo0").update do
          address "127.0.0.1/8"
          address "::1/128" unless Net.interface("lo0").addresses.any? { |ip| ip.inet6? && ip.ip == "::1" }
          up
        end
      end
      @vnet_interfaces.each { |(name, spec)| spec.apply(Net.interface(name)) }
      @routes.apply
    end
  rescue ex
    handle.remove rescue nil
    raise ex
  end

  private def configure(handle : Handle) : Nil
    previous_def
    apply_vnet(handle)
  end
end

class FreeBSD::Jail::Handle
  # Runs the block with every `FreeBSD::Net` call going to this vnet
  # jail's network stack: `jail.in_vnet { FreeBSD::Net.routes }`. See
  # `FreeBSD::Net::Vnet`.
  def in_vnet(& : -> T) : T forall T
    Net.in_vnet(@jid) { yield }
  end
end
