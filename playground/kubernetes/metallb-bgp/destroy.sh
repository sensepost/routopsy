#!/usr/bin/env bash
# Tear down the lab fabric (ToR + bridge) and the lab's k8s objects. Leaves k3s
# and MetalLB installed so you can iterate; see the walkthrough for a full
# k3s/MetalLB uninstall.
set -euo pipefail
BRIDGE=clabk8s
cd "$(dirname "$0")"

if command -v kubectl >/dev/null 2>&1; then
  export KUBECONFIG=${KUBECONFIG:-/etc/rancher/k3s/k3s.yaml}
  kubectl delete -f sample-service.yaml --ignore-not-found 2>/dev/null || true
  kubectl delete -f metallb-config.yaml --ignore-not-found 2>/dev/null || true
fi

sudo containerlab destroy -t tor.clab.yml -c || true
ip link show "$BRIDGE" >/dev/null 2>&1 && sudo ip link del "$BRIDGE" || true
echo "Lab fabric and bridge $BRIDGE removed. (k3s + MetalLB left installed.)"
