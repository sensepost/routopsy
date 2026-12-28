# Simulated VRRP master for the range's campus gateway.
#
# The dedicated vrrp/ lab uses real keepalived; that image is amd64-only, so the
# range uses a small scapy speaker instead (runs on the arm64-ready routopsy
# image). It emits VRRPv2 adverts for group 51, VIP 10.70.70.100, priority 150,
# no authentication -- authtype in {0,1} and priority < 254 is exactly what
# Routopsy flags and takes over (see protocols/vrrp.py:detect_if_vulnerable).
#
# Frames are sent at L2 (sendp) to the VRRP multicast MAC 01:00:5e:00:00:12 so
# no IP route to 224.0.0.18 is needed inside the container netns.
import time
from scapy.all import Ether, IP, sendp
from scapy.layers.vrrp import VRRP

pkt = (Ether(dst="01:00:5e:00:00:12") /
       IP(src="10.70.70.2", dst="224.0.0.18", ttl=255, proto=112) /
       VRRP(version=2, type=1, vrid=51, priority=150, ipcount=1,
            authtype=0, adv=1, addrlist=["10.70.70.100"]))

print("emitting VRRPv2 adverts: group 51, prio 150, vIP 10.70.70.100, no auth",
      flush=True)
while True:
    sendp(pkt, iface="eth1", verbose=0)
    time.sleep(1)
