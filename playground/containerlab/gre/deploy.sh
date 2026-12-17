#!/usr/bin/env bash
# Deploy the GRE tunnel-injection lab.
#
# GRE tunnels and the catch-all gre0 fallback need the host kernel's GRE
# modules; containers share the host kernel, so load them here first.
set -euo pipefail
cd "$(dirname "$0")"

echo "[*] Loading GRE kernel modules on the host..."
sudo modprobe ip_gre ip_tunnel gre 2>/dev/null || true

echo "[*] Deploying containerlab topology..."
sudo containerlab deploy -t gre.clab.yml

cat <<'EOF'

[*] Lab is up. Quick checks:

  # OSPF adjacency over the GRE tunnel (should show r2's router-id FULL):
  sudo docker exec clab-routopsygre-r1 vtysh -c 'show ip ospf neighbor'

  # Site A <-> Site B across the tunnel (learned via OSPF):
  sudo docker exec clab-routopsygre-hostA ping -c2 10.20.20.11

  # The attacker is on the underlay but is NOT the tunnel peer:
  sudo docker exec clab-routopsygre-attacker ip -4 addr show eth1

See WALKTHROUGH.md for the GRE injection attack with routopsy.
EOF
