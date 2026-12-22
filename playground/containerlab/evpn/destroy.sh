#!/usr/bin/env bash
# Tear down the EVPN-VXLAN fabric lab. The VXLAN/bridge netdevs live inside the
# container netns, so they go away with the containers -- nothing to clean on
# the host.
set -euo pipefail
cd "$(dirname "$0")"

sudo containerlab destroy -t evpn.clab.yml --cleanup

echo "Lab destroyed."
