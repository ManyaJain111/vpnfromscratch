// tun.cpp — TUN device allocation and configuration
// Preserves the ioctl(TUNSETIFF) approach from the original code.
// Address/link configuration uses the `ip` command via system() for simplicity
// and to avoid a direct netlink dependency.

#include "tun.h"
#include <fcntl.h>
#include <linux/if.h>
#include <linux/if_tun.h>
#include <sys/ioctl.h>
#include <unistd.h>
#include <cstring>
#include <cstdio>
#include <cstdarg>
#include <cstdlib>

// ── Internal helper ──────────────────────────────────────────────────────────

static bool run_cmd(const char *fmt, ...) {
    char cmd[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(cmd, sizeof(cmd), fmt, ap);
    va_end(ap);

    int rc = system(cmd);
    if (rc != 0)
        fprintf(stderr, "[tun] command failed (rc=%d): %s\n", rc, cmd);
    return rc == 0;
}

// ── Public API ───────────────────────────────────────────────────────────────

int tun_alloc(const char *dev) {
    // /dev/net/tun is the kernel's TUN/TAP multiplexor device.
    // Opening it gives us a file descriptor; ioctl(TUNSETIFF) then names
    // and configures the virtual interface.
    int fd = open("/dev/net/tun", O_RDWR);
    if (fd < 0) {
        perror("[tun] open /dev/net/tun");
        return -1;
    }

    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    // IFF_TUN  : Layer-3 (IP) packets, not Layer-2 (Ethernet frames)
    // IFF_NO_PI: suppress the 4-byte packet-info prefix OpenWRT/Linux adds;
    //            each read/write is a raw IP packet with no header wrapper.
    ifr.ifr_flags = IFF_TUN | IFF_NO_PI;
    if (dev && *dev)
        strncpy(ifr.ifr_name, dev, IFNAMSIZ - 1);

    if (ioctl(fd, TUNSETIFF, &ifr) < 0) {
        perror("[tun] ioctl(TUNSETIFF)");
        close(fd);
        return -1;
    }

    printf("[tun] allocated interface %s (fd=%d)\n", ifr.ifr_name, fd);
    return fd;
}

bool tun_set_addr(const char *dev, const char *addr, int prefix_len) {
    // Idempotent: use 'replace' if the address already exists.
    return run_cmd("ip addr replace %s/%d dev %s", addr, prefix_len, dev);
}

bool tun_set_up(const char *dev) {
    return run_cmd("ip link set %s up", dev);
}
