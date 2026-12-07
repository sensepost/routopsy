#!/usr/bin/env bash
# Bring up the lab fabric: the host bridge (the cluster's L2 segment, with the
# k3s node = this host at 10.80.80.254) and the upstream FRR "ToR" BGP router.
# Run cluster-up.sh first (or alongside) to stand up k3s + MetalLB.
set -euo pipefail
BRIDGE=clabk8s
cd "$(dirname "$0")"
ip link show "$BRIDGE" >/dev/null 2>&1 || sudo ip link add "$BRIDGE" type bridge
sudo ip link set "$BRIDGE" up
sudo ip addr replace 10.80.80.254/24 dev "$BRIDGE"
sudo containerlab deploy -t tor.clab.yml
cat <<MSG

Fabric up. The upstream ToR (FRR, AS 64512) is at 10.80.80.1; the k3s node is
this host at 10.80.80.254 (AS 64513 for MetalLB).

Next:
  1. ./cluster-up.sh                 # install k3s + MetalLB (once)
  2. kubectl apply -f metallb-config.yaml
  3. kubectl apply -f sample-service.yaml
  4. Watch the ToR learn the LoadBalancer IP:
       sudo docker exec clab-routopsyk8stor-tor vtysh -c "show bgp ipv4 unicast"
       #   *> 192.0.2.0/24  via 10.80.80.254 ... (the advertised LoadBalancer pool)

Tear down: ./destroy.sh
MSG
