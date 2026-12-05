#!/usr/bin/env bash
# Create the host bridge for the segment, put the host on it, deploy the lab.
set -euo pipefail
BRIDGE=clabeigrp
HOST_IP=10.50.50.254/24
cd "$(dirname "$0")"
if ! ip link show "$BRIDGE" >/dev/null 2>&1; then sudo ip link add "$BRIDGE" type bridge; fi
sudo ip link set "$BRIDGE" up
sudo ip addr replace "$HOST_IP" dev "$BRIDGE"
sudo containerlab deploy -t eigrp.clab.yml
cat <<MSG

Lab up. Victim speaks eigrp on 10.50.50.1. Attack from the host (routopsy-toolkit/):
  sudo .venv/bin/python main.py --interface clabeigrp --protocol eigrp --scan --scan-timeout 20
  sudo .venv/bin/python main.py --interface clabeigrp --protocol eigrp --inject 10.88.88.0/24 --target 10.50.50.1
Tear down: ./destroy.sh
MSG
