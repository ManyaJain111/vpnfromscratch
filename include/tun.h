// tun.h — TUN device creation and configuration
//
// The TUN interface is a virtual Layer-3 (IP) device in the kernel.
// Writing an IP packet to the fd injects it into the kernel's network stack;
// reading from the fd captures an outbound IP packet before it hits the wire.
// We use IFF_NO_PI so each read/write is a raw IP packet, no extra 4-byte header.

#pragma once

// Open (or create) a TUN interface by name.
// dev: e.g. "tun0". Kernel assigns a name if dev is nullptr or empty.
// Returns: open file descriptor, or -1 on failure.
int tun_alloc(const char *dev);

// Assign an IPv4 address and prefix to the TUN interface.
// addr: dotted-decimal string, e.g. "10.8.0.1"
// prefix_len: CIDR prefix, e.g. 24 for /24
// Returns: true on success.
bool tun_set_addr(const char *dev, const char *addr, int prefix_len);

// Bring the TUN interface administratively up.
// Equivalent to: ip link set <dev> up
bool tun_set_up(const char *dev);
