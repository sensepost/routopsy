# bgp_inject — historical proof-of-concept

> **Status: superseded, kept for reference.** This is an early experiment, not a
> maintained tool and not the recommended way to attack a CNI cluster. Use the
> main toolkit's BGP hijack instead (`routopsy --protocol bgp --hijack …`). See
> the [Kubernetes BGP](https://github.com/sensepost/routopsy/wiki/Kubernetes-BGP)
> and [BGP Inject](https://github.com/sensepost/routopsy/wiki/BGP-Inject) wiki
> pages.

## What it does

`bgp_inject` injects a route into a node's routing by **reusing a running BIRD
process's own BGP socket**. It `ptrace`-attaches to BIRD, writes a hardcoded BGP
UPDATE (origin IGP, empty AS_PATH, `NEXT_HOP` = your node, `LOCAL_PREF` 100) into
its address space, and calls `sendto()` on the file descriptor of an
already-**established** BGP session.

```bash
make
# find the BIRD PID (ps aux | grep bird) and the established session FD (lsof -p <pid>)
sudo ./bin/socket_send <redirect_to_ip> <pitm_ip> <bird_PID> <FD>
```

## Why it's superseded

Its only conceptual edge is riding an existing session, so it sidesteps TCP-MD5
and neighbour ACLs without opening its own peer. But its precondition is **root
code-execution on the node running BIRD**, and once you have that the `ptrace`
dance is the weakest option available:

- `birdc configure` / edit `bird.cfg` and reload, or add a route via BIRD's
  control socket;
- add kernel routes directly, or reconfigure Calico;
- stand up your own BGP speaker **from the node** (it already sits on the BGP
  segment) and use the maintained `--hijack` path.

All of those are more reliable than a single hardcoded-prefix UPDATE that depends
on the exact live FD and breaks on any BIRD version/arch change or wherever
`ptrace` is restricted (yama, seccomp, a dropped `CAP_SYS_PTRACE` in a
container).

It demonstrated a real idea — a compromised CNI node can inject into the routing
fabric — but the realistic, general attack is the **on-link rogue peer**, which
the main toolkit does properly.

The `ptrace_do` helper under [`src/ptrace_do/`](src/ptrace_do) is vendored from
<https://github.com/emptymonkey/ptrace_do> under its own licence.
