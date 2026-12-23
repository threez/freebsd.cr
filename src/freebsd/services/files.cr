# The files service: installs rendered bytes at allow-listed paths below a
# jail root, behind an nvlist-only API. See files/README.md.
require "../privsep"
require "../nvlist"
require "./files/api"
require "./files/policy"
require "./files/handler"
