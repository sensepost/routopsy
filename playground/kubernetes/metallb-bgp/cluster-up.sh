#!/usr/bin/env bash
# Stand up a minimal single-node k3s cluster and MetalLB (BGP mode).
#
# k3s is used instead of kind because it is far lighter (a single node fits in
# ~1 GB) and is itself a common bare-metal Kubernetes distribution. Traefik,
# the built-in servicelb (Klipper) and metrics-server are disabled so MetalLB
# owns LoadBalancer services and the footprint stays small.
#
# NOTE: this downloads and runs the official k3s installer and applies the
# upstream MetalLB manifest. Review both before running on anything but a
# throwaway lab host.
set -euo pipefail

# MetalLB >= 0.16 is required on recent Kubernetes (e.g. k3s v1.37): older CRDs
# declare myASN/peerASN as int32 with a uint32 maximum, which newer API-server
# schema validation rejects ("Maximum boundary value must be of type int32").
METALLB_VERSION="v0.16.2"

if ! command -v k3s >/dev/null 2>&1; then
  echo "[*] Installing k3s (minimal: no traefik/servicelb/metrics-server)..."
  curl -sfL https://get.k3s.io | \
    INSTALL_K3S_EXEC="--disable traefik --disable servicelb --disable metrics-server --write-kubeconfig-mode 644" \
    sh -
else
  echo "[*] k3s already installed."
fi

export KUBECONFIG=/etc/rancher/k3s/k3s.yaml
echo "[*] Waiting for the node to register and become Ready..."
# `kubectl wait node --all` errors with "no matching resources found" if it runs
# before the node object exists, so wait for it to appear first.
for _ in $(seq 1 30); do
  kubectl get nodes 2>/dev/null | grep -q . && break
  sleep 3
done
kubectl wait --for=condition=Ready node --all --timeout=120s

echo "[*] Installing MetalLB ${METALLB_VERSION}..."
kubectl apply -f "https://raw.githubusercontent.com/metallb/metallb/${METALLB_VERSION}/config/manifests/metallb-native.yaml"
kubectl -n metallb-system rollout status deploy/controller --timeout=180s
kubectl -n metallb-system rollout status daemonset/speaker --timeout=180s

cat <<MSG

k3s + MetalLB are up. Now configure BGP and a test service:

  export KUBECONFIG=/etc/rancher/k3s/k3s.yaml
  kubectl apply -f metallb-config.yaml     # IPAddressPool + BGPAdvertisement + BGPPeer -> ToR
  kubectl apply -f sample-service.yaml      # nginx behind a LoadBalancer service

Then confirm the ToR learns the advertised LoadBalancer route:

  sudo docker exec clab-routopsyk8stor-tor vtysh -c "show bgp ipv4 unicast"
MSG
