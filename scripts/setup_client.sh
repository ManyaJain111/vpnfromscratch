#!/usr/bin/env bash
# setup_client.sh — Configure routing so all traffic goes through the VPN
# Usage: sudo ./scripts/setup_client.sh <SERVER_REAL_IP> [TUN_DEV] [TUN_ADDR]
#   SERVER_REAL_IP : The server's public IP (NOT the 10.8.x.x virtual IP)
#   TUN_DEV        : TUN interface name (default: tun1)
#   TUN_ADDR       : Client's virtual IP (default: 10.8.0.2)
set -euo pipefail

if [[ $# -lt 1 ]]; then
    echo "Usage: sudo $0 <SERVER_REAL_IP> [TUN_DEV] [TUN_ADDR]" >&2; exit 1
fi

SERVER_IP="$1"
TUN_DEV="${2:-tun1}"
TUN_ADDR="${3:-10.8.0.2}"

# Detect the current default gateway and interface
DEF_GW=$(ip route | awk '/^default/{print $3; exit}')
DEF_IF=$(ip route | awk '/^default/{print $5; exit}')

echo "[setup] Server IP  : $SERVER_IP"
echo "[setup] TUN device : $TUN_DEV"
echo "[setup] TUN addr   : $TUN_ADDR"
echo "[setup] Default GW : $DEF_GW via $DEF_IF"

# Ensure TUN device exists, assign IP address, and bring interface UP
ip tuntap add dev "$TUN_DEV" mode tun 2>/dev/null || true
ip addr replace "$TUN_ADDR/24" dev "$TUN_DEV"
ip link set "$TUN_DEV" up

# 1. Keep a direct route to the VPN server via the real gateway.
#    Without this, the VPN's encrypted UDP packets would themselves be sent
#    through the tunnel (routing loop).
ip route replace "$SERVER_IP/32" via "$DEF_GW" dev "$DEF_IF"

# 2. Route all other traffic through the TUN interface.
#    We use two /1 routes instead of 0.0.0.0/0 so we don't remove the
#    existing default route (which is needed for the server route above).
ip route replace 0.0.0.0/1   dev "$TUN_DEV"
ip route replace 128.0.0.0/1 dev "$TUN_DEV"

echo "[setup] client routing rules applied"
echo "[setup] start client: sudo ./client --server $SERVER_IP --srvpub server_public.key"
echo "[setup] to undo: ip route del $SERVER_IP/32; ip route del 0.0.0.0/1; ip route del 128.0.0.0/1"
