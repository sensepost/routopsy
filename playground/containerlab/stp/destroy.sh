#!/usr/bin/env bash
# Tear down the STP lab. The bridges live inside the container netns, so they go
# away with the containers -- nothing to clean on the host.
set -euo pipefail
cd "$(dirname "$0")"

sudo containerlab destroy -t stp.clab.yml --cleanup

echo "Lab destroyed."
