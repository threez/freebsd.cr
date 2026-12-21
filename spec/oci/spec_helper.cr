require "../spec_helper"
require "../../src/freebsd/oci"

OCI_ROOT = {{ flag?(:freebsd) }} && LibC.getuid == 0

# A config.json as podman on FreeBSD (via ocijail) writes it, trimmed.
OCI_PODMAN_CONFIG = <<-JSON
  {
    "ociVersion": "1.1.0",
    "process": {
      "terminal": false,
      "user": {"uid": 0, "gid": 0},
      "args": ["/bin/sh", "-c", "echo hello"],
      "env": ["PATH=/usr/bin:/bin", "TERM=xterm", "HOME=/root"],
      "cwd": "/",
      "noNewPrivileges": true
    },
    "root": {"path": "rootfs", "readonly": false},
    "hostname": "web",
    "mounts": [
      {"destination": "/dev", "type": "devfs", "source": "devfs", "options": ["ruleset=4"]},
      {"destination": "/dev/fd", "type": "fdescfs", "source": "fdesc"},
      {"destination": "/tmp", "type": "tmpfs", "source": "tmpfs", "options": ["size=64m", "mode=1777", "nosuid"]},
      {"destination": "/data", "type": "bind", "source": "/srv/data", "options": ["rbind", "ro", "nosuid"]},
      {"destination": "/proc", "type": "procfs", "source": "proc"},
      {"destination": "/sys", "type": "sysfs", "source": "sysfs", "options": ["nosuid", "noexec", "ro"]}
    ],
    "annotations": {
      "org.freebsd.jail.allow.raw_sockets": "true",
      "org.freebsd.jail.allow.mount.zfs": "false",
      "org.freebsd.jail.ip4.addr": "192.0.2.10,192.0.2.11",
      "org.freebsd.jail.sysvshm": "new",
      "io.podman.annotations.init": "false"
    },
    "linux": {
      "resources": {
        "memory": {"limit": 268435456, "swap": 536870912},
        "cpu": {"quota": 50000, "period": 100000, "cpus": "0-1"},
        "pids": {"limit": 100}
      },
      "namespaces": [{"type": "pid"}]
    },
    "freebsd": {
      "jail": {"host": "new", "allow": ["set_hostname"], "enforceStatfs": 1},
      "devices": [{"path": "/dev/pf", "fileMode": 432}],
      "devfs": {"include": 4, "rules": ["path 'bpf*' unhide"]}
    }
  }
  JSON

# Parses and converts *json* as container "ct" in bundle /bundle. The mapping
# specs use `Policy.trusted`: they test what each setting turns into, not what
# a policy lets through (see policy_spec.cr for that).
def oci_convert(json : String = OCI_PODMAN_CONFIG, policy : FreeBSD::OCI::Policy = FreeBSD::OCI::Policy.trusted)
  FreeBSD::OCI.convert(FreeBSD::OCI::Config.parse(json), "ct", "/bundle", policy)
end

def oci_minimal(extra : String = "") : String
  %({"ociVersion": "1.0.2", "root": {"path": "/rootfs"}#{extra}})
end
