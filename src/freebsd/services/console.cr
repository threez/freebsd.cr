# The console service: capture guest serial consoles (an nmdm(4) end, or any
# descriptor) in capability mode. See console/README.md.
require "../privsep"
require "./console/api"
require "./console/policy"
require "./console/ring"
require "./console/handler"
