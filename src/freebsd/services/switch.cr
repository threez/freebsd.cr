# The switch service: a bridge and the taps of the guests that belong to it,
# behind an nvlist-only API. See switch/README.md.
require "./switch/api"
require "./switch/policy"
require "./switch/handler"
require "../privsep"
