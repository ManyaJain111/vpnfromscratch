// handshake.h — Noise_IK_25519_ChaChaPoly_SHA256 key exchange
//
// Pattern (from noiseprotocol.org):
//   Noise_IK(s, e, rs):
//     <- s                      (server's static pubkey known out-of-band)
//     -> e, es, s, ss           (HandshakeInit:  client → server)
//     <- e, ee, se              (HandshakeResp:  server → client)
//
// Properties:
//   • Mutual authentication: both peers prove possession of their static keys.
//   • Identity hiding: the client's static public key is encrypted in msg1;
//     a passive observer cannot link the client's identity to the handshake.
//   • Forward secrecy: ephemeral DH keys are generated fresh per session;
//     compromising long-term static keys does not expose past session traffic.
//
// Implementation uses only OpenSSL EVP primitives:
//   Curve25519 DH   → EVP_PKEY (X25519)
//   SHA-256         → EVP_sha256() / EVP_DigestXxx
//   HMAC-SHA-256    → EVP_MAC (HMAC) for the Noise HKDF construction
//   ChaChaPoly AEAD → EVP_CIPHER (chacha20-poly1305) for EncryptAndHash
//
// No cryptographic primitives are hand-implemented anywhere in this file.

#pragma once
#include "common.h"
#include <cstdint>
#include <cstddef>

// ─────────────────────────────────────────────────────────────────────────────
// Noise symmetric state: tracks h (handshake hash) and ck (chaining key).
// After Split(), send_key and recv_key hold the session's traffic keys.
// ─────────────────────────────────────────────────────────────────────────────
struct SymmetricState {
    uint8_t h[HASH_SIZE];    // handshake hash, updated with every message
    uint8_t ck[HASH_SIZE];   // chaining key, fed into HKDF at each DH step
    uint8_t k[KEY_SIZE];     // current cipher key (all-zero = no key yet)
    uint64_t n;              // cipher nonce counter for EncryptAndHash
    bool has_key;            // false until first MixKey call

    void init(const char *protocol_name);
    void mix_hash(const uint8_t *data, size_t len);
    void mix_key(const uint8_t *dh_output, size_t len);
    // Encrypt plaintext into out, authenticate against h, then MixHash(ciphertext)
    bool encrypt_and_hash(const uint8_t *plain, size_t plen, uint8_t *out, size_t *outlen);
    // Decrypt ciphertext, authenticate against h, then MixHash(ciphertext)
    bool decrypt_and_hash(const uint8_t *cipher, size_t clen, uint8_t *out, size_t *outlen);
    // Derive final session keys. Caller gets send_key and recv_key.
    void split(uint8_t send_key[KEY_SIZE], uint8_t recv_key[KEY_SIZE]);
};

// ─────────────────────────────────────────────────────────────────────────────
// Full Noise_IK handshake state
// ─────────────────────────────────────────────────────────────────────────────
struct HandshakeState {
    bool is_initiator;
    SymmetricState sym;

    // Local static keypair (loaded from key files)
    uint8_t s_pub[PUBKEY_SIZE];
    uint8_t s_priv[PRIVKEY_SIZE];

    // Local ephemeral keypair (generated fresh per handshake)
    uint8_t e_pub[PUBKEY_SIZE];
    uint8_t e_priv[PRIVKEY_SIZE];

    // Remote static pubkey (known for initiator from config; discovered by responder)
    uint8_t rs[PUBKEY_SIZE];
    bool    rs_known;

    // Remote ephemeral pubkey (discovered during handshake exchange)
    uint8_t re[PUBKEY_SIZE];
};

// Initialize a handshake as initiator.
//   s_priv, s_pub : caller's static Curve25519 keypair
//   rs_pub        : server's static public key (from config file)
//   prologue      : optional application-layer data mixed into h (may be nullptr)
void hs_init_initiator(HandshakeState &hs,
                       const uint8_t s_priv[PRIVKEY_SIZE],
                       const uint8_t s_pub[PUBKEY_SIZE],
                       const uint8_t rs_pub[PUBKEY_SIZE],
                       const uint8_t *prologue, size_t prologue_len);

// Initialize a handshake as responder.
//   s_priv, s_pub : server's static Curve25519 keypair
void hs_init_responder(HandshakeState &hs,
                       const uint8_t s_priv[PRIVKEY_SIZE],
                       const uint8_t s_pub[PUBKEY_SIZE],
                       const uint8_t *prologue, size_t prologue_len);

// Initiator: write HandshakeInit message into buf.
// msg1 wire size: 32 (e) + 48 (enc s) + 16 (enc empty payload tag) = 96 bytes
// Returns bytes written, or -1 on error.
int hs_write_msg1(HandshakeState &hs, uint8_t *buf, size_t bufsize);

// Responder: read and validate HandshakeInit.
// Populates hs.rs (initiator's static pubkey) on success.
// Returns 0 on success, -1 on failure.
int hs_read_msg1(HandshakeState &hs, const uint8_t *buf, size_t len);

// Responder: write HandshakeResp into buf.
// msg2 wire size: 32 (e) + 16 (enc empty payload tag) = 48 bytes
// Returns bytes written, or -1 on error.
int hs_write_msg2(HandshakeState &hs, uint8_t *buf, size_t bufsize);

// Initiator: read and validate HandshakeResp. Calls Split() internally.
// Returns 0 on success, -1 on failure.
int hs_read_msg2(HandshakeState &hs, const uint8_t *buf, size_t len);

// After both messages complete, extract the traffic keys.
// is_initiator determines which key is for sending vs. receiving.
void hs_get_traffic_keys(HandshakeState &hs,
                         uint8_t send_key[KEY_SIZE],
                         uint8_t recv_key[KEY_SIZE]);

// ─────────────────────────────────────────────────────────────────────────────
// Curve25519 key utilities (backed by OpenSSL EVP_PKEY X25519)
// ─────────────────────────────────────────────────────────────────────────────

// Generate a fresh Curve25519 keypair.
bool x25519_keygen(uint8_t priv[PRIVKEY_SIZE], uint8_t pub[PUBKEY_SIZE]);

// Perform Curve25519 DH: out = DH(priv, peer_pub)
// Returns false if the result is the all-zero point (invalid peer key).
bool x25519_dh(const uint8_t priv[PRIVKEY_SIZE],
               const uint8_t peer_pub[PUBKEY_SIZE],
               uint8_t out[PUBKEY_SIZE]);
