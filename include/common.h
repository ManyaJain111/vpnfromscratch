// common.h — Shared constants, packet wire format, and nonce helpers
// All UDP datagrams start with a single PktType byte so the receiver
// can dispatch to the handshake path or the data path without parsing
// further into an encrypted payload.

#pragma once
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <endian.h>   // htobe64, be64toh

// ─────────────────────────────────────────────────────────────────────────────
// Tuneable parameters
// ─────────────────────────────────────────────────────────────────────────────
static constexpr uint16_t VPN_UDP_PORT        = 5555;
static constexpr size_t   VPN_MTU             = 1420;  // TUN interface MTU
static constexpr size_t   MAX_PKT             = 65535;
static constexpr uint64_t REKEY_AFTER_PKTS    = (1ULL << 30); // ~1 billion packets
static constexpr uint32_t SESSION_TIMEOUT_SEC = 180;          // idle session GC

// ─────────────────────────────────────────────────────────────────────────────
// Packet type discriminator — first byte of every UDP datagram
// ─────────────────────────────────────────────────────────────────────────────
enum class PktType : uint8_t {
    HandshakeInit = 0x01,  // Client → Server: Noise_IK message 1
    HandshakeResp = 0x02,  // Server → Client: Noise_IK message 2
    Data          = 0x03,  // Encrypted tunnel data
};

// ─────────────────────────────────────────────────────────────────────────────
// Data packet layout (follows the PktType byte):
//   [4B session_id, BE][8B sequence number, BE][AEAD ciphertext + 16B tag]
//
// The nonce for ChaCha20-Poly1305 is derived entirely from seq (see make_nonce).
// session_id is assigned by the server during the Noise handshake and lets the
// server look up the correct per-peer CipherState without inspecting plaintext.
// ─────────────────────────────────────────────────────────────────────────────
struct __attribute__((packed)) DataHeader {
    uint32_t session_id;  // big-endian
    uint64_t seq;         // big-endian
};

// ─────────────────────────────────────────────────────────────────────────────
// Crypto sizes
// ─────────────────────────────────────────────────────────────────────────────
static constexpr size_t KEY_SIZE      = 32;  // 256-bit symmetric key
static constexpr size_t TAG_SIZE      = 16;  // Poly1305 authentication tag
static constexpr size_t NONCE_SIZE    = 12;  // ChaCha20-Poly1305 IETF nonce
static constexpr size_t PUBKEY_SIZE   = 32;  // Curve25519 public key
static constexpr size_t PRIVKEY_SIZE  = 32;  // Curve25519 private key
static constexpr size_t HASH_SIZE     = 32;  // SHA-256 digest

// ─────────────────────────────────────────────────────────────────────────────
// Nonce construction for data packets
//   12-byte IETF nonce: [4 zero bytes][8-byte big-endian seq]
//
// Nonces are safe because:
//   1. seq is strictly monotonic per session key.
//   2. Session keys are replaced at REKEY_AFTER_PKTS (well before seq wraps).
// ─────────────────────────────────────────────────────────────────────────────
inline void make_nonce(uint8_t nonce[NONCE_SIZE], uint64_t seq) {
    memset(nonce, 0, 4);
    uint64_t seq_be = htobe64(seq);
    memcpy(nonce + 4, &seq_be, 8);
}
