// client.cpp — VPN client with Noise_IK handshake, rekeying, and reconnection
#include "common.h"
#include "tun.h"
#include "crypto.h"
#include "handshake.h"
#include "session.h"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>
#include <cstring>
#include <cstdio>
#include <cstdlib>
#include <csignal>

static volatile bool g_running = true;
static void handle_signal(int) { g_running = false; }

static bool load_key_hex(const char *path, uint8_t *key, size_t keylen) {
    FILE *f = fopen(path, "r");
    if (!f) { perror(path); return false; }
    char hex[256] = {};
    fgets(hex, sizeof(hex), f);
    fclose(f);
    for (size_t i = 0; i < keylen; i++) {
        unsigned int b;
        if (sscanf(hex + i * 2, "%02x", &b) != 1) return false;
        key[i] = (uint8_t)b;
    }
    return true;
}

// ── Client session state ──────────────────────────────────────────────────────

struct ClientSession {
    bool     active = false;
    uint32_t session_id = 0;
    uint8_t  send_key[KEY_SIZE] = {};
    uint8_t  recv_key[KEY_SIZE] = {};
    uint64_t send_seq = 0;
    ReplayWindow replay;
    time_t   established_at = 0;
    uint64_t pkts_sent = 0;
};

// ── Handshake ─────────────────────────────────────────────────────────────────

static bool do_handshake(int udp_fd,
                          const sockaddr_in &server,
                          const uint8_t c_priv[PRIVKEY_SIZE],
                          const uint8_t c_pub[PUBKEY_SIZE],
                          const uint8_t s_pub[PUBKEY_SIZE],
                          ClientSession &cs) {
    HandshakeState hs = {};
    hs_init_initiator(hs, c_priv, c_pub, s_pub, nullptr, 0);

    // Send HandshakeInit (msg1)
    uint8_t msg1[256];
    msg1[0] = (uint8_t)PktType::HandshakeInit;
    int msg1_len = hs_write_msg1(hs, msg1 + 1, sizeof(msg1) - 1);
    if (msg1_len < 0) { fprintf(stderr, "[hs] msg1 failed\n"); return false; }

    if (sendto(udp_fd, msg1, 1 + msg1_len, 0,
               (const struct sockaddr *)&server, sizeof(server)) < 0) {
        perror("[hs] sendto msg1"); return false;
    }
    printf("[hs] sent HandshakeInit (%d bytes)\n", 1 + msg1_len);

    // Wait for HandshakeResp (msg2) — blocking with a 5-second timeout
    struct timeval tv = {5, 0};
    setsockopt(udp_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    uint8_t resp[256];
    ssize_t n = recv(udp_fd, resp, sizeof(resp), 0);
    if (n <= 0) { fprintf(stderr, "[hs] no response from server (timeout)\n"); return false; }

    // Remove timeout
    tv = {0, 0};
    setsockopt(udp_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    if (resp[0] != (uint8_t)PktType::HandshakeResp) {
        fprintf(stderr, "[hs] unexpected packet type 0x%02x\n", resp[0]); return false;
    }
    // resp layout: [1B type][48B msg2][4B session_id]
    if (n < 53) { fprintf(stderr, "[hs] resp too short\n"); return false; }

    if (hs_read_msg2(hs, resp + 1, 48) != 0) {
        fprintf(stderr, "[hs] msg2 rejected\n"); return false;
    }

    uint32_t sid;
    memcpy(&sid, resp + 49, 4);
    cs.session_id = ntohl(sid);
    hs_get_traffic_keys(hs, cs.send_key, cs.recv_key);
    cs.send_seq = 0;
    cs.established_at = time(nullptr);
    cs.active = true;
    cs.pkts_sent = 0;
    cs.replay = ReplayWindow{};

    printf("[hs] session established id=%08x\n", cs.session_id);
    return true;
}

// ── Data paths ───────────────────────────────────────────────────────────────

static void send_data(int udp_fd, const sockaddr_in &server,
                       ClientSession &cs,
                       const uint8_t *plain, size_t plen) {
    uint8_t pkt[MAX_PKT + 64];
    pkt[0] = (uint8_t)PktType::Data;
    DataHeader *hdr = reinterpret_cast<DataHeader *>(pkt + 1);
    hdr->session_id = htonl(cs.session_id);
    hdr->seq        = htobe64(cs.send_seq);

    size_t hdr_len = 1 + sizeof(DataHeader);
    size_t ct_len = 0;
    if (!aead_encrypt(cs.send_key, cs.send_seq,
                       pkt, hdr_len, plain, plen,
                       pkt + hdr_len, &ct_len)) return;

    cs.send_seq++;
    cs.pkts_sent++;
    sendto(udp_fd, pkt, hdr_len + ct_len, 0,
           (const struct sockaddr *)&server, sizeof(server));
}

static void recv_data(int tun_fd, const uint8_t *pkt, size_t pktlen,
                       ClientSession &cs) {
    if (pktlen < 1 + sizeof(DataHeader) + TAG_SIZE) return;

    const DataHeader *hdr = reinterpret_cast<const DataHeader *>(pkt + 1);
    uint32_t sid = ntohl(hdr->session_id);
    uint64_t seq = be64toh(hdr->seq);

    if (sid != cs.session_id) {
        fprintf(stderr, "[data] session_id mismatch %08x vs %08x\n", sid, cs.session_id);
        return;
    }
    if (!cs.replay.check(seq)) {
        fprintf(stderr, "[data] replay seq=%llu\n", (unsigned long long)seq);
        return;
    }

    const uint8_t *ct = pkt + 1 + sizeof(DataHeader);
    size_t ct_len = pktlen - 1 - sizeof(DataHeader);
    uint8_t plain[MAX_PKT];
    size_t plain_len = 0;

    if (!aead_decrypt(cs.recv_key, seq, pkt, 1 + sizeof(DataHeader),
                      ct, ct_len, plain, &plain_len)) return;

    cs.replay.mark(seq);
    write(tun_fd, plain, plain_len);
}

// ── main ─────────────────────────────────────────────────────────────────────

int main(int argc, char **argv) {
    const char *server_ip   = "127.0.0.1";
    uint16_t    server_port = VPN_UDP_PORT;
    const char *tun_dev     = "tun1";
    const char *priv_file   = "client_private.key";
    const char *pub_file    = "client_public.key";
    const char *srv_pub     = "server_public.key";
    const char *tun_addr    = "10.8.0.2";

    for (int i = 1; i < argc - 1; i++) {
        if (!strcmp(argv[i], "--server"))   server_ip   = argv[i+1];
        if (!strcmp(argv[i], "--port"))     server_port = (uint16_t)atoi(argv[i+1]);
        if (!strcmp(argv[i], "--dev"))      tun_dev     = argv[i+1];
        if (!strcmp(argv[i], "--priv"))     priv_file   = argv[i+1];
        if (!strcmp(argv[i], "--pub"))      pub_file    = argv[i+1];
        if (!strcmp(argv[i], "--srvpub"))   srv_pub     = argv[i+1];
        if (!strcmp(argv[i], "--addr"))     tun_addr    = argv[i+1];
    }

    uint8_t c_priv[PRIVKEY_SIZE], c_pub[PUBKEY_SIZE], s_pub[PUBKEY_SIZE];
    if (!load_key_hex(priv_file, c_priv, PRIVKEY_SIZE) ||
        !load_key_hex(pub_file,  c_pub,  PUBKEY_SIZE)  ||
        !load_key_hex(srv_pub,   s_pub,  PUBKEY_SIZE)) {
        fprintf(stderr, "Run: ./keygen client   (and copy server_public.key)\n");
        return 1;
    }

    // Setup TUN
    int tun_fd = tun_alloc(tun_dev);
    if (tun_fd < 0) return 1;
    tun_set_addr(tun_dev, tun_addr, 24);
    tun_set_up(tun_dev);

    // Create UDP socket (connected to server)
    int udp_fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (udp_fd < 0) { perror("socket"); return 1; }

    struct sockaddr_in server = {};
    server.sin_family = AF_INET;
    server.sin_port   = htons(server_port);
    inet_pton(AF_INET, server_ip, &server.sin_addr);

    signal(SIGINT,  handle_signal);
    signal(SIGTERM, handle_signal);

    ClientSession cs = {};
    int ep = epoll_create1(0);
    struct epoll_event ev = {};
    ev.events = EPOLLIN;
    ev.data.fd = tun_fd; epoll_ctl(ep, EPOLL_CTL_ADD, tun_fd, &ev);
    ev.data.fd = udp_fd; epoll_ctl(ep, EPOLL_CTL_ADD, udp_fd, &ev);

    // Initial handshake
    if (!do_handshake(udp_fd, server, c_priv, c_pub, s_pub, cs)) {
        fprintf(stderr, "[client] initial handshake failed\n"); return 1;
    }

    printf("[client] running (Ctrl-C to stop)\n");

    while (g_running) {
        struct epoll_event events[4];
        int nev = epoll_wait(ep, events, 4, 5000);

        for (int i = 0; i < nev; i++) {
            int fd = events[i].data.fd;

            if (fd == tun_fd) {
                uint8_t plain[MAX_PKT];
                ssize_t n = read(tun_fd, plain, sizeof(plain));
                if (n <= 0) continue;
                if (!cs.active) continue;

                // Trigger rekey if threshold reached
                if (cs.pkts_sent >= REKEY_AFTER_PKTS ||
                    (time(nullptr) - cs.established_at) >= SESSION_TIMEOUT_SEC) {
                    printf("[rekey] threshold reached — rekeying\n");
                    cs.active = false;
                    if (!do_handshake(udp_fd, server, c_priv, c_pub, s_pub, cs)) {
                        fprintf(stderr, "[rekey] failed — retrying on next packet\n");
                        continue;
                    }
                }

                send_data(udp_fd, server, cs, plain, (size_t)n);

            } else {
                uint8_t buf[MAX_PKT];
                ssize_t n = recv(udp_fd, buf, sizeof(buf), 0);
                if (n <= 0) continue;

                if (buf[0] == (uint8_t)PktType::Data)
                    recv_data(tun_fd, buf, (size_t)n, cs);
                else if (buf[0] == (uint8_t)PktType::HandshakeResp)
                    fprintf(stderr, "[client] unexpected late HandshakeResp\n");
            }
        }
    }

    close(ep); close(udp_fd); close(tun_fd);
    return 0;
}
