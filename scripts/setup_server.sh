#!/usr/bin/env bash
# setup_server.sh — Configure routing and NAT for the VPN server
# Usage: sudo ./scripts/setup_server.sh [TUN_DEV] [WAN_IFACE]
#   TUN_DEV   : TUN interface name (default: tun0)
#   WAN_IFACE : outbound internet interface (default: auto-detect via ip route)
set -euo pipefail

TUN_DEV="${1:-tun0}"
WAN_IFACE="${2:-$(ip route | awk '/^default/{print $5; exit}')}"

echo "[setup] TUN device : $TUN_DEV"
echo "[setup] WAN iface  : $WAN_IFACE"

# Ensure TUN device exists and bring interface UP
ip tuntap add dev "$TUN_DEV" mode tun 2>/dev/null || true
ip link set "$TUN_DEV" up 2>/dev/null || true

# 1. Enable IP forwarding — required for the server to route packets between
#    the VPN subnet (10.8.0.0/24) and the internet via $WAN_IFACE.
sysctl -w net.ipv4.ip_forward=1
echo "net.ipv4.ip_forward=1" >> /etc/sysctl.conf 2>/dev/null || true

# 2. NAT / MASQUERADE: packets from VPN clients leaving via the WAN interface
#    get their source IP replaced with the server's public IP. Replies are
#    de-NATed back to the client's virtual IP automatically.
iptables -t nat -C POSTROUTING -s 10.8.0.0/24 -o "$WAN_IFACE" -j MASQUERADE 2>/dev/null \
    || iptables -t nat -A POSTROUTING -s 10.8.0.0/24 -o "$WAN_IFACE" -j MASQUERADE

# 3. Allow forwarding from VPN subnet to internet
iptables -C FORWARD -i "$TUN_DEV" -o "$WAN_IFACE" -j ACCEPT 2>/dev/null \
    || iptables -A FORWARD -i "$TUN_DEV" -o "$WAN_IFACE" -j ACCEPT

# 4. Allow established/related return traffic
iptables -C FORWARD -i "$WAN_IFACE" -o "$TUN_DEV" \
         -m state --state RELATED,ESTABLISHED -j ACCEPT 2>/dev/null \
    || iptables -A FORWARD -i "$WAN_IFACE" -o "$TUN_DEV" \
                -m state --state RELATED,ESTABLISHED -j ACCEPT

# 5. Allow UDP VPN port through (if a DROP default policy is in place)
iptables -C INPUT -p udp --dport 5555 -j ACCEPT 2>/dev/null \
    || iptables -A INPUT -p udp --dport 5555 -j ACCEPT

echo "[setup] server routing rules applied"
echo "[setup] start server: sudo ./server --priv server_private.key --pub server_public.key"
