#!/usr/bin/env bash
# Tear down the GENEVE overlay lab. The GENEVE/bridge netdevs live inside the
# container netns, so they go away with the containers -- nothing to clean on
# the host.
set -euo pipefail
cd "$(dirname "$0")"

sudo containerlab destroy -t geneve.clab.yml --cleanup

echo "Lab destroyed."
