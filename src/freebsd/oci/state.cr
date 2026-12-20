require "json"

module FreeBSD::OCI
  # The lifecycle states of the runtime-spec, in the order a container
  # passes them.
  enum Status
    Creating
    Created
    Running
    Stopped

    # The runtime-spec's name of the status (`"created"`).
    def label : String
      to_s.downcase
    end
  end

  # A container as `Runtime` keeps it in `<root>/<id>/state.json`.
  #
  # The first five fields are the runtime-spec's state object
  # (`ociVersion`, `id`, `status`, `pid`, `bundle`, `annotations`); the rest
  # is what deleting the container needs without the bundle: the jail, its
  # mounts, devfs ruleset and rctl rules.
  class State
    include JSON::Serializable

    @[JSON::Field(key: "ociVersion")]
    property oci_version : String
    property id : String
    property status : Status
    # The container process as seen from the host; 0 until it is started.
    property pid : Int32 = 0
    property bundle : String
    property annotations : Hash(String, String) = {} of String => String
    # Name of the jail (the container id).
    property jail : String
    property jid : Int32 = 0
    # Mounts on the host, outermost first.
    property mounts : Array(String) = [] of String
    # The devfs ruleset defined for the container, if any.
    @[JSON::Field(key: "devfsRuleset")]
    property devfs_ruleset : Int32?
    # True when rctl rules were added for the jail.
    property? rctl : Bool = false
    property created : String = ""
    # `OCI.convert` warnings, as text.
    property warnings : Array(String) = [] of String

    def initialize(@oci_version : String, @id : String, @status : Status, @bundle : String,
                   @jail : String, @annotations : Hash(String, String) = {} of String => String)
    end

    # The runtime-spec state object only (what `runc state` prints).
    def to_oci_json : String
      JSON.build do |json|
        json.object do
          json.field "ociVersion", @oci_version
          json.field "id", @id
          json.field "status", @status.label
          json.field "pid", @pid
          json.field "bundle", @bundle
          json.field "annotations" do
            @annotations.to_json(json)
          end
        end
      end
    end
  end
end
