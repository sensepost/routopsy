# Simulated HSRPv1 active router.
#
# There is no open-source HSRP daemon (HSRP is Cisco-proprietary; FRR doesn't
# implement it and keepalived is VRRP-only), so this lab's "victim router" is a
# small scapy speaker that emits HSRPv1 hello packets as the Active router.
# That is enough for Routopsy to detect the group and attempt a takeover, but
# it is a crafted speaker, not a real routing device.
import time
from scapy.all import IP, UDP, send
from scapy.layers.hsrp import HSRP

pkt = IP(src="10.71.71.2", dst="224.0.0.2", ttl=1) / UDP(sport=1985, dport=1985) / HSRP(
    opcode=0, state=16, hellotime=3, holdtime=10,
    priority=100, group=1, auth=b"cisco\x00\x00\x00", virtualIP="10.71.71.100")

print("emitting HSRPv1 active hellos: group 1, prio 100, vIP 10.71.71.100", flush=True)
while True:
    send(pkt, iface="eth1", verbose=0)
    time.sleep(3)
