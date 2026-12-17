#!/usr/bin/env bash
# Deploy the 6in4 / SIT tunnel-injection lab.
#
# 6in4 tunnels and the catch-all sit0 fallback need the host kernel's sit module;
# containers share the host kernel, so load it here first.
set -euo pipefail
cd "$(dirname "$0")"

echo "[*] Loading 6in4/SIT kernel module on the host..."
sudo modprobe sit 2>/dev/null || true

echo "[*] Deploying containerlab topology..."
sudo containerlab deploy -t sit.clab.yml

cat <<'EOF'

[*] Lab is up. Quick checks:

  # OSPFv3 adjacency over the 6in4 tunnel (should show r2's router-id Full):
  sudo docker exec clab-routopsysit-r1 vtysh -c 'show ipv6 ospf6 neighbor'

  # Site A <-> Site B across the tunnel (learned via OSPFv3):
  sudo docker exec clab-routopsysit-hostA ping6 -c2 2001:db8:20::11

  # The attacker is on the underlay but is NOT the tunnel peer:
  sudo docker exec clab-routopsysit-attacker ip addr show eth1

See WALKTHROUGH.md for the 6in4 injection attack with routopsy.
EOF
