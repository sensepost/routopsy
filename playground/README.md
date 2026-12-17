# Routopsy playground

Deliberately vulnerable networks for practising Routopsy attacks safely. Run
these on a lab host you control — they stand up routing/FHRP daemons (and a
VXLAN overlay) with weak or no authentication.

## containerlab labs (recommended)

[`containerlab/`](containerlab) has a lab for **every** protocol, built as
[containerlab](https://containerlab.dev/) topologies — OSPF, RIP, EIGRP, IS-IS,
BGP, the `-local` intercepts, FHRP (VRRP + a simulated HSRP + GLBP), a VXLAN
overlay, a GRE tunnel-injection lab, an LLDP recon lab, an STP root-takeover lab, an ARP MITM lab, a VLAN double-tag hopping lab, and an authenticated lab for the [auth-cracking](../routopsy-toolkit/README.md)
workflow. Each lab has a `deploy.sh` that prints the exact attack commands and a
step-by-step `WALKTHROUGH.md`.

Start here: [`containerlab/README.md`](containerlab/README.md).

There is also a Kubernetes BGP lab (k3s + MetalLB) under
[`kubernetes/metallb-bgp/`](kubernetes/metallb-bgp) — see the
[Kubernetes BGP wiki page](https://github.com/sensepost/routopsy/wiki/Kubernetes-BGP).

## Attacking the lab

From the host, point Routopsy at the interface facing the lab network and run a
scan, then an attack, against the chosen protocol. See
[`../routopsy-toolkit/README.md`](../routopsy-toolkit/README.md) for the full
command reference.

---

> The `DRP/` and `FHRP/` directories hold the original plain-`docker compose`
> labs. They are superseded by the containerlab labs above and are no longer
> documented here; use the containerlab labs instead.
