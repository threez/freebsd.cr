# The archive service: untrusted archive parsing and decompression
# (libarchive) in a process that holds no privileges and runs in Capsicum
# capability mode. See `services/archive/README.md`.
#
# ```
# require "freebsd/services/archive"
# ```
require "./archive/api"
require "./archive/handler"
