# GLBP gateway-takeover walkthrough

> **The "victim router" here is simulated.** GLBP is Cisco-proprietary and there
> is **no open-source GLBP daemon** — FRR doesn't implement it and scapy has no
> GLBP layer. So this lab's Active Virtual Gateway is a small **scapy speaker**
> ([`glbp_speaker.py`](glbp_speaker.py)) that emits raw GLBP active hellos. It's
> enough to exercise Routopsy's GLBP **scan** and AVG takeover, but it is a
> crafted speaker, not a real routing device, and it won't actually reroute the
> victim's traffic the way a real gateway would.

GLBP elects one **Active Virtual Gateway (AVG)** per group by priority; the AVG
owns the group's virtual IP and hands out virtual MACs to the Active Virtual
Forwarders (AVFs). The speaker is the AVG for GLBP group 1, VIP `10.72.72.100`,
priority 100, no authentication — the condition Routopsy flags (`VG state=Active`,
`priority < 255`, no MD5). GLBP runs over **UDP/3222**, multicast **224.0.0.102**.

## Deploy

```bash
cd playground/containerlab/glbp
./deploy.sh
```

The speaker node installs `iproute2` + `scapy` at start, so give it ~40–60s,
then confirm the hellos decode as GLBP (tshark has a GLBP dissector):

```bash
sudo tshark -ni clabglbp -f "udp port 3222" -c 1 -O glbp
#   Gateway Load Balancing Protocol
#     ... Hello ... VG state: Active (0x20) ... Priority: 100 ... Virtual IPv4: 10.72.72.100
```

## Scan

```bash
cd ../../../routopsy-toolkit
sudo .venv/bin/python main.py --interface clabglbp --protocol glbp --scan --count 5
#   [+]Detected a vulnerable GLBP Active gateway 10.72.72.2 (group 1, priority 100, virtual IP 10.72.72.100)
```

## Attack — take over the group (become the AVG)

```bash
sudo .venv/bin/python main.py --interface clabglbp --protocol glbp \
     --attack --target 10.72.72.2 --attack-count 15 --count 5
```

Routopsy sends GLBP hellos advertising itself as the Active gateway at the
maximum priority (255), plumbs the virtual IP locally so it answers ARP for it,
enables IP forwarding, SNATs, and points its own default route at the real
gateway so the victim's traffic is transparently relayed. `--attack-count` is
how many GLBP packets to send before it cleans up.

> ⚠️ **Run this from a host you have out-of-band/console access to.** Like the
> HSRP attack, the GLBP takeover enables IP forwarding and manipulates the
> attacker host's routing. If it is interrupted before its cleanup runs it can
> leave the host's networking in a broken state — recover with `--clean`, or
> reboot if you can't. Don't run it on a box you can only reach over the path
> it's attacking.

## Clean up

```bash
sudo .venv/bin/python main.py --interface clabglbp --protocol glbp --clean --target 10.72.72.2
cd ../playground/containerlab/glbp && ./destroy.sh
```
