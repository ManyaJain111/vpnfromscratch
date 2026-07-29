// session.cpp — Per-peer session management, IP pool, and replay protection

#include "session.h"
#include <openssl/rand.h>
#include <vector>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <arpa/inet.h>
#include <sstream>
#include <iomanip>

// ─────────────────────────────────────────────────────────────────────────────
// ReplayWindow (RFC 4303 §3.4.3 sliding-window algorithm)
//
// The window bitmask tracks the last 64 sequence numbers before max_seq.
// bit 0 of window = max_seq itself
// bit 63 of window = max_seq - 63  (oldest packet still in window)
// Packets older than (max_seq - 64) are unconditionally rejected.
// ─────────────────────────────────────────────────────────────────────────────

bool ReplayWindow::check(uint64_t seq) const {
    if (!initialized) return true;  // First packet always accepted

    if (seq > max_seq) return true;  // New high watermark — accept

    uint64_t diff = max_seq - seq;
    if (diff >= 64) return false;    // Too old — outside window

    // Check if this bit position is already set (= replay)
    return !((window >> diff) & 1);
}

void ReplayWindow::mark(uint64_t seq) {
    if (!initialized) {
        initialized = true;
        max_seq = seq;
        window = 1;  // bit 0 set = max_seq received
        return;
    }

    if (seq > max_seq) {
        // Slide the window forward
        uint64_t shift = seq - max_seq;
        window = (shift >= 64) ? 0 : (window << shift);
        window |= 1;  // mark the new max_seq
        max_seq = seq;
    } else {
        // Mark within the existing window
        uint64_t diff = max_seq - seq;
        window |= (1ULL << diff);
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// IPPool — 10.8.0.1 through 10.8.0.254
// 10.8.0.0 = network address, 10.8.0.255 = broadcast — both reserved.
// ─────────────────────────────────────────────────────────────────────────────

IPPool::IPPool() {
    memset(used, 0, sizeof(used));
    used[0] = 1;    // reserve .0
    used[255] = 1;  // reserve .255
}

in_addr_t IPPool::allocate() {
    for (int i = 1; i <= 254; i++) {
        if (!used[i]) {
            used[i] = 1;
            // Build 10.8.0.i in network byte order
            struct in_addr a;
            char buf[32];
            snprintf(buf, sizeof(buf), "10.8.0.%d", i);
            inet_pton(AF_INET, buf, &a);
            return a.s_addr;
        }
    }
    fprintf(stderr, "[pool] IP pool exhausted\n");
    return 0;
}

void IPPool::release(in_addr_t addr) {
    struct in_addr a; a.s_addr = addr;
    char buf[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &a, buf, sizeof(buf));
    // Extract last octet
    const char *dot = strrchr(buf, '.');
    if (dot) {
        int i = atoi(dot + 1);
        if (i >= 0 && i <= 255) used[i] = 0;
    }
}

std::string IPPool::to_string(in_addr_t addr) {
    struct in_addr a; a.s_addr = addr;
    char buf[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &a, buf, sizeof(buf));
    return std::string(buf);
}

// ─────────────────────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────────────────────

std::string pubkey_to_hex(const uint8_t pub[PUBKEY_SIZE]) {
    std::ostringstream ss;
    for (size_t i = 0; i < PUBKEY_SIZE; i++)
        ss << std::hex << std::setw(2) << std::setfill('0') << (int)pub[i];
    return ss.str();
}

uint32_t new_session_id() {
    uint32_t id = 0;
    RAND_bytes((uint8_t *)&id, 4);
    return id ? id : 1;  // avoid 0
}

// ─────────────────────────────────────────────────────────────────────────────
// PeerTable
// ─────────────────────────────────────────────────────────────────────────────

Session *PeerTable::find_by_id(uint32_t session_id) {
    auto it = by_id_.find(session_id);
    if (it == by_id_.end()) return nullptr;
    auto jt = table_.find(it->second);
    if (jt == table_.end()) return nullptr;
    return &jt->second;
}

Session *PeerTable::find_by_pubkey(const uint8_t pubkey[PUBKEY_SIZE]) {
    auto it = table_.find(pubkey_to_hex(pubkey));
    return it == table_.end() ? nullptr : &it->second;
}

Session *PeerTable::find_by_vip(in_addr_t vip) {
    for (auto &kv : table_)
        if (kv.second.virtual_ip == vip) return &kv.second;
    return nullptr;
}

void PeerTable::insert(Session s) {
    std::string key = pubkey_to_hex(s.peer_static_pub);
    by_id_[s.id] = key;
    table_[key] = std::move(s);
}

void PeerTable::gc(IPPool &pool) {
    time_t now = time(nullptr);
    std::vector<std::string> to_remove;
    for (auto &kv : table_) {
        const Session &s = kv.second;
        bool timed_out = (now - s.last_active) > (time_t)SESSION_TIMEOUT_SEC * 2;
        if (s.state == SessionState::Expired || timed_out) {
            pool.release(s.virtual_ip);
            by_id_.erase(s.id);
            to_remove.push_back(kv.first);
            printf("[gc] removed session %08x (peer %s)\n",
                   s.id, kv.first.substr(0, 16).c_str());
        }
    }
    for (auto &k : to_remove) table_.erase(k);
}
