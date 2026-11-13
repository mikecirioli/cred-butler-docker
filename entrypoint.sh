#!/bin/sh
# Entrypoint wrapper — adds VPN routes (as root), then drops to uid 1000.
#
# The cred-butler container runs on a Docker bridge network but needs to reach
# hosts on Tailscale/VPN subnets (e.g. dogfooding.cloudbees.com at 10.125.x.x).
# These are only routable via the host's Tailscale interface. We add a route
# through the host gateway (docker bridge) so the container can reach them.
#
# Requires: cap_add: [NET_ADMIN] in docker-compose.yml
# Container starts as root (no user: in compose), adds routes, then gosu → 1000.

set -e

# Add routes for Tailscale/VPN subnets via the default gateway (host bridge).
GATEWAY=$(ip route | grep default | awk '{print $3}')
if [ -n "$GATEWAY" ]; then
    ip route add 10.125.0.0/16 via "$GATEWAY" 2>/dev/null || true
    ip route add 100.64.0.0/10 via "$GATEWAY" 2>/dev/null || true
fi

# The /run/cred-butler bind mount's host-side directory is sometimes auto-created
# by the Docker daemon as root (e.g. when the daemon's filesystem view of the
# host-side mount source differs from the invoking shell's - a sandboxed/dind
# setup, or just a never-before-created directory). Fix ownership here, while
# still root, rather than depending on the host side already being uid 1000.
chown 1000:1000 /run/cred-butler 2>/dev/null || true

# Drop privileges and exec the proxy as uid 1000 (same as previous user: directive).
# This preserves: chmod-600 /secrets readability, socket ownership by host user.
exec gosu 1000:1000 "$@"
