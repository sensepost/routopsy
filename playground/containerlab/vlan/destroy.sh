#!/usr/bin/env bash
# Tear down the VLAN double-tag hopping lab.
set -euo pipefail
cd "$(dirname "$0")"

sudo containerlab destroy -t vlan.clab.yml --cleanup

echo "Lab destroyed."
