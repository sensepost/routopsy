# syntax=docker/dockerfile:1
#
# routopsy toolkit image.
#
# Two-stage build: the first stage resolves the locked dependency set with uv
# into a self-contained virtualenv; the runtime stage carries only that venv
# plus the handful of system tools routopsy shells out to at runtime.
#
# Build (from the repo root):
#   docker build -t routopsy -f routopsy-toolkit/Dockerfile routopsy-toolkit
#
# Run (routopsy needs the real host network and raw sockets; the DRP engine
# also launches a sibling FRR container via the host Docker socket):
#   docker run --rm -it \
#     --network host \
#     --cap-add NET_RAW --cap-add NET_ADMIN \
#     -v /var/run/docker.sock:/var/run/docker.sock \
#     routopsy --scan --interface eth0
#
# See routopsy-toolkit/README.md for the full capability/flag matrix.

# ---- build stage -----------------------------------------------------------
FROM ghcr.io/astral-sh/uv:python3.12-bookworm-slim AS builder

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never

WORKDIR /app

# Resolve dependencies first (without the project) so this layer is cached and
# only re-runs when pyproject.toml / uv.lock change -- not on every src edit.
COPY pyproject.toml uv.lock ./
RUN uv sync --locked --no-install-project --no-dev

# Now install the project itself against the already-resolved environment.
# README.md is required because pyproject.toml points `readme` at it.
COPY README.md ./
COPY src ./src
RUN uv sync --locked --no-dev

# ---- runtime stage ---------------------------------------------------------
FROM python:3.12-slim-bookworm

# libpcap0.8  -> scapy's BPF sniffing/sending
# iproute2    -> `ip addr add/flush`, neighbour flush (HSRP/GLBP/VXLAN paths)
# procps      -> `sysctl` (toggles net.ipv4.ip_forward during FHRP MITM)
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        libpcap0.8 \
        iproute2 \
        procps \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY --from=builder /app /app

# Put the venv's console scripts (routopsy) on PATH.
ENV PATH="/app/.venv/bin:$PATH"

ENTRYPOINT ["routopsy"]
CMD ["--help"]
