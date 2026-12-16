#!/usr/bin/env bash
# Tear down the ARP MITM lab.
set -euo pipefail
cd "$(dirname "$0")"

sudo containerlab destroy -t arp.clab.yml --cleanup

echo "Lab destroyed."
