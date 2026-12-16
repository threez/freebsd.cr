# Entry point for dummynet(4), the traffic shaper and network emulator
# (dnctl(8)): pipes with a bandwidth, delay and loss rate, queues that
# share a scheduler with weights or priorities, and schedulers, including
# CoDel/PIE queue management. pf rules send traffic to them with `dnpipe`
# and `dnqueue` (see `FreeBSD::PF`); ipfw rules with `pipe` and `queue`.
#
# Provides:
# - `FreeBSD::Dummynet.configure_pipe` / `.pipes` / `.pipe?` / `.delete_pipe`
# - `FreeBSD::Dummynet.configure_queue` / `.queues` / `.queue?` / `.delete_queue`
# - `FreeBSD::Dummynet.configure_scheduler` / `.schedulers` / `.scheduler?` /
#   `.delete_scheduler`
# - `FreeBSD::Dummynet.flush` and `.available?`
#
# ```
# require "freebsd/dummynet"
#
# # A 10 Mbit/s link with 40 ms delay and 1 % loss (dnctl pipe 1 config …)
# FreeBSD::Dummynet.configure_pipe(1, bandwidth: 10_000_000, delay: 40.milliseconds, packet_loss: 0.01)
# FreeBSD::Dummynet.pipes.each { |pipe| p pipe.flows }
# ```
#
# Everything but `available?` needs root (in a jail: its own vnet); the
# dummynet module must be loaded (`kldload dummynet`).
module FreeBSD::Dummynet
  # True when running on a platform with dummynet (FreeBSD).
  SUPPORTED = {{ flag?(:freebsd) }}
end

require "./dummynet/errors"
require "./dummynet/lib_dummynet"
require "./dummynet/types"
require "./dummynet/api"
