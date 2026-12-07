# Kubernetes BGP lab (MetalLB) — walkthrough

A bare-metal-style Kubernetes cluster that speaks **BGP**, so you can see — and
later attack — the routing that makes cluster service IPs reachable. This is
**Phase 0** of the cloud-native track: it stands up the cluster and proves it is
peering BGP and advertising a LoadBalancer IP. The Routopsy attack itself
(peering as a rogue speaker / injecting a more-specific) is a later phase.

```
            BGP (AS 64513 -> AS 64512), unauthenticated
  k3s node  ───────────────────────────────────────────▶  FRR "ToR"
  10.80.80.254                                             10.80.80.1
  (MetalLB speaker advertises 192.0.2.0/24)                (learns the route)
        │                                                        │
        └───────────────────── clabk8s bridge ───────────────────┘
                         (Routopsy also sits here)
```

- **k3s node** = the lab host itself, at `10.80.80.254` on the `clabk8s` bridge,
  running MetalLB in **BGP mode** as AS 64513.
- **ToR** = an FRR router (containerlab) at `10.80.80.1`, AS 64512, that MetalLB
  peers with. No MD5, no import policy — the weak default posture Routopsy targets.
- MetalLB advertises the LoadBalancer pool `192.0.2.0/24` (RFC 5737 TEST-NET) and
  a `/32` for each LoadBalancer service IP it hands out.

> **Lab host only.** This installs k3s (a systemd service) and changes the host's
> bridges/routing. Use a throwaway VM you have console access to. Requirements:
> Docker, [containerlab](https://containerlab.dev/install/), ~1.5 GB free RAM,
> and outbound internet (to pull k3s + MetalLB).

## 1. Cluster + MetalLB

```bash
cd playground/kubernetes/metallb-bgp
./cluster-up.sh        # installs minimal k3s + MetalLB (once)
```

`cluster-up.sh` runs the official k3s installer (traefik/servicelb/metrics-server
disabled) and applies the upstream MetalLB manifest. Review it first — it
downloads and runs code as root.

## 2. Fabric (ToR + segment)

```bash
./deploy-fabric.sh     # creates the clabk8s bridge (+ host IP) and the FRR ToR
```

## 3. Peer + advertise

```bash
export KUBECONFIG=/etc/rancher/k3s/k3s.yaml
kubectl apply -f metallb-config.yaml     # BGPPeer -> ToR, IPAddressPool, advertisement
kubectl apply -f sample-service.yaml      # nginx behind a LoadBalancer service
```

Give MetalLB a few seconds to establish the session and the service to get an IP:

```bash
kubectl get svc web -w
#   web   LoadBalancer   10.43.x.x   192.0.2.1   80:3xxxx/TCP
```

## 4. Confirm the cluster is peering BGP

On the ToR, the session should be Established and the LoadBalancer route learned
from the node:

```bash
sudo docker exec clab-routopsyk8stor-tor vtysh -c "show bgp summary"
#   Neighbor     V  AS         ... State/PfxRcd
#   10.80.80.254 4  64513      ...  Established   ...

sudo docker exec clab-routopsyk8stor-tor vtysh -c "show bgp ipv4 unicast"
#   *> 192.0.2.0/24   10.80.80.254   ...        (the pool)
#   *> 192.0.2.1/32   10.80.80.254   ...        (the LoadBalancer service IP)
```

That `192.0.2.1/32 via 10.80.80.254` is a cluster LoadBalancer IP reachable
purely through BGP — the exact thing a rogue speaker can hijack with a
more-specific or an equal route (a later phase).

## Tear down

```bash
./destroy.sh           # removes the service, MetalLB config, ToR and bridge
```

To remove k3s and MetalLB entirely:

```bash
/usr/local/bin/k3s-uninstall.sh
```
