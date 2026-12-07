# Simulated GLBP Active Virtual Gateway (AVG).
#
# GLBP is Cisco-proprietary; there is no open-source GLBP daemon and scapy has
# no GLBP layer, so this lab's "victim router" is a small speaker that emits raw
# GLBP Active hello packets. That is enough for Routopsy to detect the group and
# attempt an AVG takeover, but it is a crafted speaker, not a real routing
# device.
#
# GLBP runs over UDP/3222 and (for IPv4) multicasts to 224.0.0.102.
import socket
import struct
import time

from scapy.all import IP, UDP, Raw, send, get_if_hwaddr

IFACE = "eth1"
SRC_IP = "10.72.72.2"
VIRTUAL_IP = "10.72.72.100"
GROUP = 1
PRIORITY = 100
HELLO_MS = 3000
HOLD_MS = 10000
GLBP_MCAST = "224.0.0.102"
GLBP_PORT = 3222
STATE_ACTIVE = 0x20


def build_glbp_hello():
    owner = bytes(int(o, 16) for o in get_if_hwaddr(IFACE).split(":"))
    header = (struct.pack("B", 1) + struct.pack("B", 0) + struct.pack(">H", GROUP)
              + struct.pack(">H", 0) + owner)
    vip = socket.inet_aton(VIRTUAL_IP)
    hello_tlv = (
        struct.pack("B", 1) + struct.pack("B", 28) +
        struct.pack("B", 0) + struct.pack("B", STATE_ACTIVE) +
        struct.pack("B", 0) + struct.pack("B", PRIORITY) +
        struct.pack(">H", 0) +
        struct.pack(">I", HELLO_MS) + struct.pack(">I", HOLD_MS) +
        struct.pack(">H", 0) + struct.pack(">H", 0) + struct.pack(">H", 0) +
        struct.pack("B", 1) + struct.pack("B", 4) + vip
    )
    return header + hello_tlv


pkt = IP(src=SRC_IP, dst=GLBP_MCAST, ttl=1) / UDP(sport=GLBP_PORT, dport=GLBP_PORT) / Raw(build_glbp_hello())

print("emitting GLBP active hellos: group {}, prio {}, vIP {}".format(
    GROUP, PRIORITY, VIRTUAL_IP), flush=True)
while True:
    send(pkt, iface=IFACE, verbose=0)
    time.sleep(HELLO_MS / 1000)
