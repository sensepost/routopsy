#!/usr/bin/env bash
# Tear down the LLDP recon lab.
set -euo pipefail
cd "$(dirname "$0")"

sudo containerlab destroy -t lldp.clab.yml --cleanup

echo "Lab destroyed."
