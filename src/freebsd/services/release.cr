# The release service: downloads and verifies FreeBSD VM images for a
# client that must not have the network, in an unprivileged process that
# is told which mirrors, versions and sizes are allowed and writes only
# into a directory descriptor. See `services/release/README.md`.
#
# ```
# require "freebsd/services/release"
# ```
require "./release/api"
require "./release/handler"
