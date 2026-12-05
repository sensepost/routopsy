# Routopsy playground

Deliberately vulnerable networks for practising Routopsy attacks safely, built
from containers and Docker Compose. Run these on a lab host you control — they
stand up routing/FHRP daemons with weak or no authentication.

> Requires Docker with the Compose v2 plugin (`docker compose`). The FHRP
> helper script also falls back to the legacy `docker-compose` binary.

## DRP — Dynamic Routing Protocols (`DRP/`)

A small OSPF/RIP/EIGRP network: an [FRRouting](https://frrouting.org/) router
(`R1`) and a victim host sharing its network namespace.

| File | Scenario |
|------|----------|
| `minilab.yml` | Base lab — OSPF, RIP and EIGRP with no authentication. |
| `minilab_auth.yml` | Same, but with routing authentication configured. |
| `minilab_22.yml` | Variant topology. |

```bash
cd DRP
docker compose -f minilab.yml up -d

# inspect the router
docker exec R1 vtysh -c "show ip ospf"
docker exec R1 vtysh -c "show ip route"

docker compose -f minilab.yml down
```

The router image is pinned to `frrouting/frr:v8.4.1`. Daemons are selected in
`frr_configs/daemons`; per-router protocol configs live under
`frr_configs/R<n>/`.

## FHRP — First-Hop Redundancy Protocols (`FHRP/`)

A VRRP master/slave pair (keepalived) plus a victim, wired so the victim routes
through the virtual IP.

```bash
cd FHRP
./vulnerable_vrrp_network.sh up      # create network + containers
./vulnerable_vrrp_network.sh down    # tear down
```

`master_vrrp.conf` / `slave_vrrp.conf` hold the keepalived configs.

## Attacking the lab

From the host, point Routopsy at the interface facing the lab network and run a
scan, then an attack, against the chosen protocol. See
[`../routopsy-toolkit/README.md`](../routopsy-toolkit/README.md) for the full
command reference.
