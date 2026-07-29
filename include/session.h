// session.h — Per-peer session state, IP address pool, and replay protection
//
// Each connected peer has a Session object that holds:
//   • Traffic keys derived from the Noise handshake
//   • Monotonically increasing send sequence counter
//   • RFC 4303-style sliding-window replay protection for receive
//   • Assigned virtual IP in the 10.8.0.0/24 subnet
//   • Current UDP source address (updated on roaming, WireGuard-style)
//   • Rekeying / expiry timestamps

#pragma once
#include "common.h"
#include <cstdint>
#include <cstring>
#include <ctime>
#include <string>
#include <unordered_map>
#include <netinet/in.h>

// ─────────────────────────────────────────────────────────────────────────────
// Replay-protection sliding window (RFC 4303 §3.4.3)
//
// We maintain the highest received sequence number (max_seq) and a 64-bit
// bitmask (window) where bit i represents the packet at max_seq - i.
// ─────────────────────────────────────────────────────────────────────────────
struct ReplayWindow {
    uint64_t max_seq = 0;
    uint64_t window  = 0;   // bit 0 = max_seq, bit 63 = max_seq - 63
    bool     initialized = false;

    // Returns true if seq should be accepted (not a replay), false otherwise.
    // Call mark_received() after a successful AEAD decrypt to update state.
    bool check(uint64_t seq) const;

    // Record seq as received. Call only after check() returns true.
    void mark(uint64_t seq);
};

// ─────────────────────────────────────────────────────────────────────────────
// Per-peer session
// ─────────────────────────────────────────────────────────────────────────────
enum class SessionState {
    Handshaking,   // Noise handshake in progress
    Active,        // Traffic keys established, data flowing
    NeedsRekey,    // Rekey threshold reached; next handshake scheduled
    Expired,       // Session timed out; to be removed from table
};

struct Session {
    uint32_t      id;                    // Assigned by server in msg2
    SessionState  state = SessionState::Handshaking;

    // Traffic keys (from Noise Split())
    uint8_t send_key[KEY_SIZE] = {};
    uint8_t recv_key[KEY_SIZE] = {};

    // Sequence counters
    uint64_t send_seq = 0;              // incremented before each encrypt
    ReplayWindow replay;

    // Peer identity (Curve25519 static public key, hex-encoded as map key)
    uint8_t peer_static_pub[PUBKEY_SIZE] = {};

    // Assigned virtual IP in 10.8.0.x (network byte order)
    in_addr_t virtual_ip = 0;

    // Current UDP endpoint — updated silently on roaming
    sockaddr_in peer_addr = {};

    // Timing
    time_t established_at = 0;
    time_t last_active    = 0;

    // Packet counter for rekeying
    uint64_t pkts_sent = 0;
    uint64_t pkts_recv = 0;

    // Check if rekeying is due
    bool needs_rekey() const {
        return pkts_sent >= REKEY_AFTER_PKTS ||
               (time(nullptr) - established_at) >= (time_t)SESSION_TIMEOUT_SEC;
    }
};

// ─────────────────────────────────────────────────────────────────────────────
// Virtual IP pool — allocates addresses from 10.8.0.1 – 10.8.0.254
// ─────────────────────────────────────────────────────────────────────────────
class IPPool {
public:
    IPPool();
    // Allocate the next free address. Returns 0 if pool is exhausted.
    in_addr_t allocate();
    // Return an address to the pool.
    void release(in_addr_t addr);
    // Human-readable string for logging
    static std::string to_string(in_addr_t addr);

private:
    uint8_t used[256] = {};  // used[i]=1 if 10.8.0.i is allocated
};

// ─────────────────────────────────────────────────────────────────────────────
// Peer table — maps hex(peer_static_pub) → Session
// ─────────────────────────────────────────────────────────────────────────────
class PeerTable {
public:
    // Look up a session by its server-assigned numeric ID.
    Session *find_by_id(uint32_t session_id);

    // Look up a session by the peer's static public key.
    Session *find_by_pubkey(const uint8_t pubkey[PUBKEY_SIZE]);

    // Look up a session by the peer's current virtual IP.
    Session *find_by_vip(in_addr_t vip);

    // Insert a new session (takes ownership of the Session object).
    void insert(Session s);

    // Remove expired sessions; release their IPs back to the pool.
    void gc(IPPool &pool);

    // Iterate all sessions (for TUN→UDP routing)
    std::unordered_map<std::string, Session> &all() { return table_; }

private:
    std::unordered_map<std::string, Session> table_;  // keyed by hex pubkey
    std::unordered_map<uint32_t, std::string> by_id_; // session_id → hex pubkey
};

// ─────────────────────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────────────────────
std::string pubkey_to_hex(const uint8_t pub[PUBKEY_SIZE]);
uint32_t    new_session_id();  // cryptographically random 32-bit ID
