// server.cpp — Multi-peer VPN server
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
#include <openssl/rand.h>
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

static int create_udp_socket(uint16_t port) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) { perror("socket"); return -1; }
    int opt = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in addr = {};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons(port);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind"); close(fd); return -1;
    }
    return fd;
}

// ── Handshake ────────────────────────────────────────────────────────────────

static void handle_handshake_init(int udp_fd,
                                   const uint8_t *pkt, size_t pktlen,
                                   const sockaddr_in &src,
                                   const uint8_t s_priv[PRIVKEY_SIZE],
                                   const uint8_t s_pub[PUBKEY_SIZE],
                                   PeerTable &peers, IPPool &pool) {
    if (pktlen < 97) return;

    HandshakeState hs = {};
    hs_init_responder(hs, s_priv, s_pub, nullptr, 0);
    if (hs_read_msg1(hs, pkt + 1, pktlen - 1) != 0) return;

    // Build msg2 response
    uint8_t resp[256];
    resp[0] = (uint8_t)PktType::HandshakeResp;
    int msg2_len = hs_write_msg2(hs, resp + 1, sizeof(resp) - 5);
    if (msg2_len < 0) return;

    // Create session
    Session sess = {};
    sess.id = new_session_id();
    sess.state = SessionState::Active;
    memcpy(sess.peer_static_pub, hs.rs, PUBKEY_SIZE);
    sess.peer_addr = src;
    sess.virtual_ip = pool.allocate();
    if (!sess.virtual_ip) { fprintf(stderr, "[hs] pool exhausted\n"); return; }
    sess.established_at = sess.last_active = time(nullptr);
    hs_get_traffic_keys(hs, sess.send_key, sess.recv_key);

    printf("[hs] session %08x peer=%.16s vip=%s\n",
           sess.id,
           pubkey_to_hex(sess.peer_static_pub).c_str(),
           IPPool::to_string(sess.virtual_ip).c_str());

    // Append session_id so client knows which ID to use for data packets
    uint32_t sid_be = htonl(sess.id);
    memcpy(resp + 1 + msg2_len, &sid_be, 4);
    sendto(udp_fd, resp, 1 + msg2_len + 4, 0,
           (const struct sockaddr *)&src, sizeof(src));

    peers.insert(std::move(sess));
}

// ── Data packet path ─────────────────────────────────────────────────────────

static void handle_data_pkt(int tun_fd,
                              const uint8_t *pkt, size_t pktlen,
                              const sockaddr_in &src,
                              PeerTable &peers) {
    if (pktlen < 1 + sizeof(DataHeader) + TAG_SIZE) return;

    const DataHeader *hdr = reinterpret_cast<const DataHeader *>(pkt + 1);
    uint32_t sid = ntohl(hdr->session_id);
    uint64_t seq = be64toh(hdr->seq);

    Session *sess = peers.find_by_id(sid);
    if (!sess || (sess->state != SessionState::Active &&
                  sess->state != SessionState::NeedsRekey)) return;

    // Replay check BEFORE decryption (avoids decryption oracle)
    if (!sess->replay.check(seq)) {
        fprintf(stderr, "[data] replay seq=%llu sid=%08x\n",
                (unsigned long long)seq, sid);
        return;
    }

    const uint8_t *ct = pkt + 1 + sizeof(DataHeader);
    size_t ct_len = pktlen - 1 - sizeof(DataHeader);
    uint8_t plain[MAX_PKT];
    size_t plain_len = 0;

    if (!aead_decrypt(sess->recv_key, seq, pkt, 1 + sizeof(DataHeader),
                      ct, ct_len, plain, &plain_len)) return;

    sess->replay.mark(seq);
    sess->last_active = time(nullptr);
    sess->pkts_recv++;

    // WireGuard-style roaming: silently update peer address if it changed
    if (memcmp(&sess->peer_addr, &src, sizeof(src)) != 0) {
        char ip[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &src.sin_addr, ip, sizeof(ip));
        printf("[data] session %08x roamed to %s:%d\n", sid, ip, ntohs(src.sin_port));
        sess->peer_addr = src;
    }

    if (sess->needs_rekey() && sess->state == SessionState::Active) {
        sess->state = SessionState::NeedsRekey;
        printf("[rekey] session %08x: threshold reached\n", sid);
    }

    write(tun_fd, plain, plain_len);
}

// ── TUN → peer forwarding ────────────────────────────────────────────────────

static void forward_tun_packet(int udp_fd, int tun_fd, PeerTable &peers) {
    uint8_t plain[MAX_PKT];
    ssize_t n = read(tun_fd, plain, sizeof(plain));
    if (n < 20) return;

    // Destination IP is at bytes 16-19 of the IPv4 header
    in_addr_t dst;
    memcpy(&dst, plain + 16, 4);

    Session *sess = peers.find_by_vip(dst);
    if (!sess || (sess->state != SessionState::Active &&
                  sess->state != SessionState::NeedsRekey)) return;

    uint8_t pkt[MAX_PKT + 64];
    pkt[0] = (uint8_t)PktType::Data;
    DataHeader *hdr = reinterpret_cast<DataHeader *>(pkt + 1);
    hdr->session_id = htonl(sess->id);
    hdr->seq        = htobe64(sess->send_seq);

    size_t ct_len = 0;
    size_t hdr_len = 1 + sizeof(DataHeader);
    if (!aead_encrypt(sess->send_key, sess->send_seq,
                       pkt, hdr_len, plain, (size_t)n,
                       pkt + hdr_len, &ct_len)) return;

    sess->send_seq++;
    sess->pkts_sent++;
    sendto(udp_fd, pkt, hdr_len + ct_len, 0,
           (const struct sockaddr *)&sess->peer_addr, sizeof(sess->peer_addr));
}

// ── main ─────────────────────────────────────────────────────────────────────

int main(int argc, char **argv) {
    const char *priv_file = "server_private.key";
    const char *pub_file  = "server_public.key";
    const char *tun_dev   = "tun0";
    uint16_t    port      = VPN_UDP_PORT;

    for (int i = 1; i < argc - 1; i++) {
        if (!strcmp(argv[i], "--priv")) priv_file = argv[i+1];
        if (!strcmp(argv[i], "--pub"))  pub_file  = argv[i+1];
        if (!strcmp(argv[i], "--dev"))  tun_dev   = argv[i+1];
        if (!strcmp(argv[i], "--port")) port      = (uint16_t)atoi(argv[i+1]);
    }

    uint8_t s_priv[PRIVKEY_SIZE], s_pub[PUBKEY_SIZE];
    if (!load_key_hex(priv_file, s_priv, PRIVKEY_SIZE) ||
        !load_key_hex(pub_file,  s_pub,  PUBKEY_SIZE)) {
        fprintf(stderr, "Run: ./keygen server\n"); return 1;
    }

    int tun_fd = tun_alloc(tun_dev);
    if (tun_fd < 0) return 1;
    tun_set_addr(tun_dev, "10.8.0.1", 24);
    tun_set_up(tun_dev);

    int udp_fd = create_udp_socket(port);
    if (udp_fd < 0) return 1;

    int ep = epoll_create1(0);
    struct epoll_event ev = {};
    ev.events = EPOLLIN;
    ev.data.fd = tun_fd; epoll_ctl(ep, EPOLL_CTL_ADD, tun_fd, &ev);
    ev.data.fd = udp_fd; epoll_ctl(ep, EPOLL_CTL_ADD, udp_fd, &ev);

    PeerTable peers;
    IPPool    pool;

    signal(SIGINT,  handle_signal);
    signal(SIGTERM, handle_signal);
    printf("[server] ready on UDP:%d  tun=%s\n", port, tun_dev);

    time_t last_gc = time(nullptr);
    while (g_running) {
        struct epoll_event events[8];
        int nev = epoll_wait(ep, events, 8, 5000);
        for (int i = 0; i < nev; i++) {
            int fd = events[i].data.fd;
            if (fd == tun_fd) {
                forward_tun_packet(udp_fd, tun_fd, peers);
            } else {
                uint8_t buf[MAX_PKT];
                struct sockaddr_in src = {};
                socklen_t slen = sizeof(src);
                ssize_t n = recvfrom(udp_fd, buf, sizeof(buf), 0,
                                     (struct sockaddr *)&src, &slen);
                if (n <= 0) continue;
                if (buf[0] == (uint8_t)PktType::HandshakeInit)
                    handle_handshake_init(udp_fd, buf, (size_t)n, src, s_priv, s_pub, peers, pool);
                else if (buf[0] == (uint8_t)PktType::Data)
                    handle_data_pkt(tun_fd, buf, (size_t)n, src, peers);
            }
        }
        if (time(nullptr) - last_gc > 30) { peers.gc(pool); last_gc = time(nullptr); }
    }

    close(ep); close(udp_fd); close(tun_fd);
    return 0;
}
