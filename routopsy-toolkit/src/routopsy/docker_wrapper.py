import docker
import os
import routopsy.protocols.vrrp as vrrp
from routopsy.state import user_var

from routopsy.state import vulnerable_eigrp_packets
from routopsy.state import vulnerable_hsrp_packets
from routopsy.state import vulnerable_ospf_packets
from routopsy.state import vulnerable_rip_packets
from routopsy.state import vulnerable_vrrp_packets
from routopsy.state import vulnerable_bgp_packets
from routopsy.state import vulnerable_isis_packets

import time

import colorama
from colorama import Fore, Back, Style
colorama.init(autoreset=True)

# Base image used for the weaponised virtual routers. Centralised here so the
# version only needs bumping in one place.
FRR_IMAGE = 'frrouting/frr:v8.4.1'

# FRR's watchfrr sizes allocations to the container's max open-file limit. On
# hosts (e.g. recent Debian/containerd) that hand containers an enormous default
# nofile limit, this makes FRR try to allocate gigabytes and abort on startup
# ("out of memory: failed to allocate ... bytes"). Cap it so FRR starts anywhere.
FRR_ULIMITS = [docker.types.Ulimit(name='nofile', soft=65536, hard=65536)]


def _existing_volumes(volumes):
    """Drop bind mounts whose source file is missing.

    If --target does not match a detected speaker, the per-target config file is
    never generated. Docker, asked to bind-mount a non-existent source path,
    silently creates it as a *directory* — which then makes later runs crash
    with IsADirectoryError when they try to open that path as a file. Skipping
    missing sources keeps the run safe and leaves /tmp/config uncorrupted.
    """
    kept = {}
    for src, spec in volumes.items():
        if os.path.exists(src):
            kept[src] = spec
        else:
            print(Fore.YELLOW + Style.BRIGHT + '[-]Skipping missing config {} (is --target a host the scan actually found?)'.format(src))
    return kept

_client = None


def get_client():
    """Lazily create the Docker client.

    Connecting at import time meant every invocation (even ``--help``) needed a
    running Docker daemon. Defer it so only the code paths that actually talk to
    Docker require one, and fail with a clear message when it is unavailable.
    """
    global _client
    if _client is None:
        try:
            _client = docker.from_env()
            _client.ping()
        except Exception as exc:
            raise SystemExit(
                Fore.RED + Style.BRIGHT
                + '[!] Could not connect to the Docker daemon: {}\n'.format(exc)
                + '    Routopsy needs Docker running to deploy its virtual routers.'
            )
    return _client


def get_learned_routes(name='routopsy-frr'):
    """Return FRR's `show ip route json` output from the weaponised router.

    This is what the router learned over the adjacency -- the networks the
    routing domain is willing to share with a new peer. Returns the raw JSON
    string, or '' if the container isn't running / the command fails.
    """
    try:
        container = get_client().containers.get(name)
        result = container.exec_run(['vtysh', '-c', 'show ip route json'])
        output = result.output if hasattr(result, 'output') else result[1]
        if isinstance(output, bytes):
            output = output.decode('utf-8', 'ignore')
        return output or ''
    except Exception:
        return ''


def stop_and_remove_containers():
    for container in get_client().containers.list(all=True):
        if 'routopsy-frr' in container.name:
            container.stop()
            container.remove()

        if 'routopsy-peer-frr' in container.name:
            container.stop()
            container.remove() 

        if vrrp.docker_container_name in container.name:
            container.stop()
            container.remove()

def build_and_run_container():

    docker_name = 'routopsy-frr'

    ospf_vulnerable = False
    eigrp_vulnerable = False
    rip_vulnerable = False
    bgp_vulnerable = False
    isis_vulnerable = False

    for v_packet in vulnerable_eigrp_packets:
        eigrp_vulnerable = True

    for v_packet in vulnerable_ospf_packets:
        ospf_vulnerable = True

    for v_packet in vulnerable_rip_packets:
        rip_vulnerable = True

    for v_packet in vulnerable_bgp_packets:
        bgp_vulnerable = True

    for v_packet in vulnerable_isis_packets:
        isis_vulnerable = True

    volumes = {'{}/daemons'.format(user_var.path):{'bind': '/etc/frr/daemons', 'mode': 'rw'}}

    if ospf_vulnerable and 'ospf' in user_var.protocol:
        ospf_volume = {'{}/{}_ospfd.conf'.format(user_var.path, user_var.target):{'bind': '/etc/frr/ospfd.conf', 'mode': 'rw'}}
        volumes.update(ospf_volume)

    if eigrp_vulnerable and 'eigrp' in user_var.protocol:
        eigrp_volume = {'{}/{}_eigrpd.conf'.format(user_var.path, user_var.target):{'bind': '/etc/frr/eigrpd.conf', 'mode': 'rw'}}
        volumes.update(eigrp_volume)

    if rip_vulnerable and 'rip' in user_var.protocol:
        rip_volume = {'{}/{}_ripd.conf'.format(user_var.path, user_var.target):{'bind': '/etc/frr/ripd.conf', 'mode': 'rw'}}
        volumes.update(rip_volume)

    if bgp_vulnerable and 'bgp' in user_var.protocol:
        bgp_volume = {'{}/{}_bgpd.conf'.format(user_var.path, user_var.target):{'bind': '/etc/frr/bgpd.conf', 'mode': 'rw'}}
        volumes.update(bgp_volume)

    if isis_vulnerable and 'isis' in user_var.protocol:
        isis_volume = {'{}/{}_isisd.conf'.format(user_var.path, user_var.target):{'bind': '/etc/frr/isisd.conf', 'mode': 'rw'}}
        volumes.update(isis_volume)

    if user_var.inject or user_var.redirect:
        volumes.update({'{}/{}_staticd.conf'.format(user_var.path, user_var.target):{'bind': '/etc/frr/staticd.conf', 'mode': 'rw'}})
        volumes.update({'{}/{}_pbrd.conf'.format(user_var.path, user_var.target): {'bind': '/etc/frr/pbrd.conf', 'mode': 'rw'}})
    
    if user_var.inject_local or user_var.redirect_local:
        volumes.update({'{}/{}_zebra.conf'.format(user_var.path, user_var.target):{'bind': '/etc/frr/zebra.conf', 'mode': 'rw'}})

    container = get_client().containers.run(FRR_IMAGE, name=docker_name, cap_add=\
    ['NET_ADMIN', 'NET_RAW', 'SYS_ADMIN'], detach=True, network='host',\
                          ulimits=FRR_ULIMITS, volumes=_existing_volumes(volumes))

    if 'running' in get_client().containers.get(docker_name).status:
        print(Fore.CYAN + Style.BRIGHT + '[+]Created and running container {}'.format(container.name))
    else:
        print('Created container {}, but something happened and it wont run.'.format(container.name))
        print('Logs from Docker:\n{}'.format(get_client().containers.get(docker_name).logs))

def build_and_run_peer_container():

    docker_name = 'routopsy-peer-frr'

    volumes = {'{}/daemons'.format(user_var.path):{'bind': '/etc/frr/daemons', 'mode': 'rw'}}

    volume = None

    if 'ospf' in user_var.protocol:
        volume = {'{}/{}_peer_ospfd.conf'.format(user_var.path, user_var.target):{'bind': '/etc/frr/ospfd.conf', 'mode': 'rw'}}
        volumes.update(volume)

    if 'rip' in user_var.protocol:
        volume = {'{}/{}_peer_ripd.conf'.format(user_var.path, user_var.target):{'bind': '/etc/frr/ripd.conf', 'mode': 'rw'}}
        volumes.update(volume)

    if user_var.inject_local or user_var.redirect_local:
        volumes.update({'{}/{}_peer_staticd.conf'.format(user_var.path, user_var.target):{'bind': '/etc/frr/staticd.conf', 'mode': 'rw'}})

    container = get_client().containers.run(FRR_IMAGE, name=docker_name, cap_add=\
    ['NET_ADMIN', 'NET_RAW', 'SYS_ADMIN'], detach=True, ulimits=FRR_ULIMITS, volumes=_existing_volumes(volumes))
    
    if 'running' in get_client().containers.get(docker_name).status:
        print(Fore.CYAN + Style.BRIGHT + '[+]Created and running container {}'.format(container.name))
    else:
        print('Created container {}, but something happened and it wont run.'.format(container.name))
        print('Logs from Docker:\n{}'.format(get_client().containers.get(docker_name).logs))


def build_and_run_container_vrrp():
    docker_name = vrrp.docker_container_name

    vrrp_vulnerable = True

    for v_packet in vulnerable_vrrp_packets:
        vrrp_vulnerable = True

    if vrrp_vulnerable:
        volume = {'{}/{}_keepalived.conf'.format(user_var.path, user_var.target):{'bind': '/usr/local/etc/keepalived/keepalived.conf', 'mode': 'rw'}}
        container = get_client().containers.run(vrrp.docker_image, name=vrrp.docker_container_name, cap_add=vrrp.docker_capabilities, detach=True, network='host',volumes=_existing_volumes(volume))

        if 'running' in get_client().containers.get(vrrp.docker_container_name).status: 
            print(Fore.CYAN + Style.BRIGHT + '[+]Created and running container {}'.format(container.name))
        else:
            print('Created container {}, but something happened and it wont run.'.format(container.name))
            print('Logs from Docker:\n{}'.format(get_client().containers.get(vrrp.docker_container_name).logs))


def run_ettercap_container_once():

    docker_name = 'etter'
    volumes = {'/tmp/': {'bind': '/stuff/', 'mode': 'rw'}}
    # volumes = {user_var.path: {'bind': '/stuff/', 'mode': 'rw'}}

    container = get_client().containers.run('mrecco/ettercap', "-Tqr /stuff/ospf_auth.pcap",
                                      name=docker_name, cap_add=['NET_ADMIN', 'SYS_ADMIN'], detach=True,
                                      volumes=volumes)

    time.sleep(1)
    output = container.logs()
    outfile = open("/tmp/etter_hashes.txt", "w")
    # outfile = open('{}/etter_hashes.txt'.format(user_var.path), 'w')

    for line in output.strip().decode().splitlines():
        outfile.write(line)
        outfile.write('\n')

    outfile.close()
    container.stop()
    container.remove()



