# routopsy

Routopsy is a toolkit built to attack often overlooked networking protocols. Routopsy currently supports attacks against Dynamic Routing Protocols (DRP) and First-Hop Redundancy Protocols (FHRP). Most of the attacks currently implemented make use of a weaponised 'virtual router' as opposed to implementing protocols from scratch. The tooling is not limited to the virtual routers, and allows for further attacks to be implemented in python3 or by adding additional containers.

For further information regarding the usage and such, refer to the Wiki @ https://github.com/sensepost/routopsy/wiki

Background and the attack premise are covered in the SensePost blog post and
Black Hat USA 2020 talk: [Routopsy – Hacking Routing with Routers](https://sensepost.com/blog/2020/routopsy-hacking-routing-with-routers/).

## Repository layout

| Path | What it is |
|------|------------|
| [`routopsy-toolkit/`](routopsy-toolkit) | The main tool — scanner + weaponised virtual router. See its [README](routopsy-toolkit/README.md). |
| [`playground/`](playground) | Deliberately vulnerable containerlab labs (OSPF/RIP/EIGRP/IS-IS/BGP, FHRP, VXLAN, k8s BGP) to practise against. See its [README](playground/README.md). |
| [`bgp_inject/`](bgp_inject) | Historical proof-of-concept: C tool that `ptrace`s a Calico node's BIRD process to reuse its BGP socket. Superseded by the main toolkit's BGP hijack — see [`bgp_inject/README.md`](bgp_inject/README.md). |

## Quick start

Routopsy must run on **Linux as root** with a running **Docker** daemon.

```bash
# system build/runtime deps (Debian/Ubuntu/Kali)
sudo apt install -y iptables docker.io

# install uv (https://docs.astral.sh/uv/getting-started/installation/), then:
cd routopsy-toolkit
uv sync

sudo -E uv run routopsy --interface <iface> --protocol ospf --scan
```

Or run it straight from a container (no local Python/uv needed):

```bash
docker build -t routopsy -f routopsy-toolkit/Dockerfile routopsy-toolkit
docker run --rm -it --network host --cap-add NET_RAW --cap-add NET_ADMIN \
  -v /var/run/docker.sock:/var/run/docker.sock \
  routopsy --interface <iface> --protocol ospf --scan
```

See [`routopsy-toolkit/README.md`](routopsy-toolkit/README.md) for the full
command reference and [`playground/README.md`](playground/README.md) for a safe
lab to try it against.

> Only use Routopsy against networks you are authorised to test.
