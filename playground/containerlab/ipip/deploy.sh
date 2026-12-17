#!/usr/bin/env bash
# Deploy the IP-in-IP tunnel-injection lab.
#
# IP-in-IP tunnels and the catch-all tunl0 fallback need the host kernel's ipip
# module; containers share the host kernel, so load it here first.
set -euo pipefail
cd "$(dirname "$0")"

echo "[*] Loading IP-in-IP kernel module on the host..."
sudo modprobe ipip ip_tunnel tunnel4 2>/dev/null || true

echo "[*] Deploying containerlab topology..."
sudo containerlab deploy -t ipip.clab.yml

cat <<'EOF'

[*] Lab is up. Quick checks:

  # OSPF adjacency over the IP-in-IP tunnel (should show r2's router-id FULL):
  sudo docker exec clab-routopsyipip-r1 vtysh -c 'show ip ospf neighbor'

  # Site A <-> Site B across the tunnel (learned via OSPF):
  sudo docker exec clab-routopsyipip-hostA ping -c2 10.20.20.11

  # The attacker is on the underlay but is NOT the tunnel peer:
  sudo docker exec clab-routopsyipip-attacker ip -4 addr show eth1

See WALKTHROUGH.md for the IP-in-IP injection attack with routopsy.
EOF
