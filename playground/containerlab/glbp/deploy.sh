#!/usr/bin/env bash
# Create the host bridge for the segment, put the attacker (host) on it, deploy.
set -euo pipefail
BRIDGE=clabglbp
cd "$(dirname "$0")"
ip link show "$BRIDGE" >/dev/null 2>&1 || sudo ip link add "$BRIDGE" type bridge
sudo ip link set "$BRIDGE" up
# GLBP multicasts to 224.0.0.102; disable IGMP snooping so the hellos flood to
# the host (attacker) port rather than being pruned.
sudo ip link set "$BRIDGE" type bridge mcast_snooping 0 || true
sudo ip addr replace 10.72.72.254/24 dev "$BRIDGE"
sudo containerlab deploy -t glbp.clab.yml
cat <<MSG

Lab up. Legitimate glbp_speaker owns VIP 10.72.72.100 as the Active Virtual
Gateway; victim defaults through it. Attack from the host (from routopsy-toolkit/):

  sudo .venv/bin/python main.py --interface clabglbp --protocol glbp --scan --count 5
  sudo .venv/bin/python main.py --interface clabglbp --protocol glbp --attack --target 10.72.72.2 --count 5

Tear down: ./destroy.sh
MSG
