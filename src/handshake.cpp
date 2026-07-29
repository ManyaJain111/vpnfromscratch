// handshake.cpp — Noise_IK_25519_ChaChaPoly_SHA256 state machine
//
// Every function maps directly to a step described in the Noise Protocol spec
// (https://noiseprotocol.org/noise.html). Reading this file alongside that spec
// is the best way to understand the design.
//
// Primitives used (all from OpenSSL; nothing hand-implemented):
//   DH       → EVP_PKEY X25519
//   SHA-256  → EVP_DigestXxx
//   HMAC-256 → EVP_MAC HMAC/SHA-256  (used to build Noise HKDF)
//   ChaChaPoly AEAD → EVP_CIPHER chacha20-poly1305 (for EncryptAndHash)

#include "handshake.h"
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/hmac.h>
#include <openssl/err.h>
#include <cstring>
#include <cstdio>
#include <endian.h>

// ─────────────────────────────────────────────────────────────────────────────
// Noise protocol identifier
// h is initialised to HASH(protocol_name), padded with zeros if shorter.
// ─────────────────────────────────────────────────────────────────────────────
static const char PROTOCOL_NAME[] = "Noise_IK_25519_ChaChaPoly_SHA256";

// ─────────────────────────────────────────────────────────────────────────────
// SHA-256 helpers
// ─────────────────────────────────────────────────────────────────────────────

static bool sha256(const uint8_t *data, size_t len, uint8_t out[HASH_SIZE]) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) return false;
    unsigned int olen = HASH_SIZE;
    bool ok = EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) &&
              EVP_DigestUpdate(ctx, data, len) &&
              EVP_DigestFinal_ex(ctx, out, &olen);
    EVP_MD_CTX_free(ctx);
    return ok;
}

// HMAC-SHA-256(key, data) → out[32]
static bool hmac_sha256(const uint8_t *key, size_t keylen,
                         const uint8_t *data, size_t datalen,
                         uint8_t out[HASH_SIZE]) {
    unsigned int olen = HASH_SIZE;
    return HMAC(EVP_sha256(), key, (int)keylen,
                data, datalen, out, &olen) != nullptr;
}

// Noise HKDF with num_outputs = 2 or 3.
// Produces 32-byte outputs from a chaining key and input key material.
// See Noise spec §4 for the derivation:
//   temp_key = HMAC(ck, ikm)
//   out1 = HMAC(temp_key, 0x01)
//   out2 = HMAC(temp_key, out1 || 0x02)
//   out3 = HMAC(temp_key, out2 || 0x03)  [optional]
static bool noise_hkdf(const uint8_t ck[HASH_SIZE],
                        const uint8_t *ikm, size_t ikm_len,
                        int num_outputs,
                        uint8_t out1[HASH_SIZE],
                        uint8_t out2[HASH_SIZE],
                        uint8_t out3[HASH_SIZE] = nullptr) {
    uint8_t temp[HASH_SIZE];
    if (!hmac_sha256(ck, HASH_SIZE, ikm, ikm_len, temp)) return false;

    uint8_t b1[1] = {0x01};
    if (!hmac_sha256(temp, HASH_SIZE, b1, 1, out1)) return false;
    if (num_outputs < 2) return true;

    uint8_t in2[HASH_SIZE + 1];
    memcpy(in2, out1, HASH_SIZE); in2[HASH_SIZE] = 0x02;
    if (!hmac_sha256(temp, HASH_SIZE, in2, HASH_SIZE + 1, out2)) return false;
    if (num_outputs < 3 || !out3) return true;

    uint8_t in3[HASH_SIZE + 1];
    memcpy(in3, out2, HASH_SIZE); in3[HASH_SIZE] = 0x03;
    return hmac_sha256(temp, HASH_SIZE, in3, HASH_SIZE + 1, out3);
}

// ─────────────────────────────────────────────────────────────────────────────
// Curve25519 DH via OpenSSL EVP_PKEY
// ─────────────────────────────────────────────────────────────────────────────

bool x25519_keygen(uint8_t priv[PRIVKEY_SIZE], uint8_t pub[PUBKEY_SIZE]) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr);
    if (!ctx) return false;
    EVP_PKEY *pkey = nullptr;
    if (EVP_PKEY_keygen_init(ctx) <= 0 || EVP_PKEY_keygen(ctx, &pkey) <= 0) {
        EVP_PKEY_CTX_free(ctx);
        return false;
    }
    size_t len = PRIVKEY_SIZE;
    bool ok = EVP_PKEY_get_raw_private_key(pkey, priv, &len) == 1;
    len = PUBKEY_SIZE;
    ok = ok && (EVP_PKEY_get_raw_public_key(pkey, pub, &len) == 1);
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(ctx);
    return ok;
}

bool x25519_dh(const uint8_t priv[PRIVKEY_SIZE],
               const uint8_t peer_pub[PUBKEY_SIZE],
               uint8_t out[PUBKEY_SIZE]) {
    EVP_PKEY *local = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr,
                                                    priv, PRIVKEY_SIZE);
    EVP_PKEY *remote = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr,
                                                    peer_pub, PUBKEY_SIZE);
    if (!local || !remote) { EVP_PKEY_free(local); EVP_PKEY_free(remote); return false; }

    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(local, nullptr);
    size_t outlen = PUBKEY_SIZE;
    bool ok = ctx &&
              EVP_PKEY_derive_init(ctx) > 0 &&
              EVP_PKEY_derive_set_peer(ctx, remote) > 0 &&
              EVP_PKEY_derive(ctx, out, &outlen) > 0;

    // Reject the all-zero output (low-order point attack)
    if (ok) {
        uint8_t zero[PUBKEY_SIZE] = {};
        if (memcmp(out, zero, PUBKEY_SIZE) == 0) {
            fprintf(stderr, "[hs] x25519_dh: low-order point detected\n");
            ok = false;
        }
    }

    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(local);
    EVP_PKEY_free(remote);
    return ok;
}

// ─────────────────────────────────────────────────────────────────────────────
// SymmetricState
// ─────────────────────────────────────────────────────────────────────────────

void SymmetricState::init(const char *protocol_name) {
    size_t plen = strlen(protocol_name);
    // h = SHA256(protocol_name)  [Noise spec: if len(name) <= HASHLEN, pad; else hash]
    if (plen <= HASH_SIZE) {
        memset(h, 0, HASH_SIZE);
        memcpy(h, protocol_name, plen);
    } else {
        sha256((const uint8_t *)protocol_name, plen, h);
    }
    memcpy(ck, h, HASH_SIZE);          // ck = h
    memset(k, 0, KEY_SIZE);
    n = 0;
    has_key = false;
}

void SymmetricState::mix_hash(const uint8_t *data, size_t len) {
    // h = SHA256(h || data)
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr);
    EVP_DigestUpdate(ctx, h, HASH_SIZE);
    EVP_DigestUpdate(ctx, data, len);
    unsigned int olen = HASH_SIZE;
    EVP_DigestFinal_ex(ctx, h, &olen);
    EVP_MD_CTX_free(ctx);
}

void SymmetricState::mix_key(const uint8_t *dh_output, size_t len) {
    // (ck, temp_k) = HKDF(ck, dh_output, 2)
    uint8_t temp_k[HASH_SIZE];
    noise_hkdf(ck, dh_output, len, 2, ck, temp_k);
    memcpy(k, temp_k, KEY_SIZE);
    n = 0;
    has_key = true;
}

// Internal AEAD encrypt used during handshake (not data packets).
// Uses the SymmetricState's own k and n — separate from session traffic keys.
static bool hs_aead_encrypt(const uint8_t k[KEY_SIZE], uint64_t n_val,
                              const uint8_t *ad, size_t adlen,
                              const uint8_t *plain, size_t plen,
                              uint8_t *out, size_t *outlen) {
    // Nonce: 4 zero bytes + 8-byte little-endian n (Noise spec §4)
    uint8_t nonce[12] = {};
    uint64_t n_le = htole64(n_val);
    memcpy(nonce + 4, &n_le, 8);

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return false;
    bool ok = false;
    int len = 0;

    if (!EVP_EncryptInit_ex(ctx, EVP_chacha20_poly1305(), nullptr, nullptr, nullptr)) goto done;
    if (!EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, nullptr)) goto done;
    if (!EVP_EncryptInit_ex(ctx, nullptr, nullptr, k, nonce)) goto done;
    if (adlen > 0 && !EVP_EncryptUpdate(ctx, nullptr, &len, ad, (int)adlen)) goto done;
    if (!EVP_EncryptUpdate(ctx, out, &len, plain, (int)plen)) goto done;
    *outlen = (size_t)len;
    if (!EVP_EncryptFinal_ex(ctx, out + len, &len)) goto done;
    *outlen += (size_t)len;
    if (!EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, TAG_SIZE, out + *outlen)) goto done;
    *outlen += TAG_SIZE;
    ok = true;
done:
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

static bool hs_aead_decrypt(const uint8_t k[KEY_SIZE], uint64_t n_val,
                              const uint8_t *ad, size_t adlen,
                              const uint8_t *cipher, size_t clen,
                              uint8_t *out, size_t *outlen) {
    if (clen < TAG_SIZE) return false;
    uint8_t nonce[12] = {};
    uint64_t n_le = htole64(n_val);
    memcpy(nonce + 4, &n_le, 8);

    size_t ctlen = clen - TAG_SIZE;
    const uint8_t *tag = cipher + ctlen;

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return false;
    bool ok = false;
    int len = 0;

    if (!EVP_DecryptInit_ex(ctx, EVP_chacha20_poly1305(), nullptr, nullptr, nullptr)) goto done;
    if (!EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, nullptr)) goto done;
    if (!EVP_DecryptInit_ex(ctx, nullptr, nullptr, k, nonce)) goto done;
    if (!EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, TAG_SIZE, (void *)tag)) goto done;
    if (adlen > 0 && !EVP_DecryptUpdate(ctx, nullptr, &len, ad, (int)adlen)) goto done;
    if (!EVP_DecryptUpdate(ctx, out, &len, cipher, (int)ctlen)) goto done;
    *outlen = (size_t)len;
    if (EVP_DecryptFinal_ex(ctx, out + len, &len) != 1) goto done;
    *outlen += (size_t)len;
    ok = true;
done:
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

bool SymmetricState::encrypt_and_hash(const uint8_t *plain, size_t plen,
                                       uint8_t *out, size_t *outlen) {
    if (!has_key) {
        // No key yet: pass through unencrypted, just mix into h
        memcpy(out, plain, plen);
        *outlen = plen;
        mix_hash(plain, plen);
        return true;
    }
    if (!hs_aead_encrypt(k, n, h, HASH_SIZE, plain, plen, out, outlen)) return false;
    mix_hash(out, *outlen);
    n++;
    return true;
}

bool SymmetricState::decrypt_and_hash(const uint8_t *cipher, size_t clen,
                                       uint8_t *out, size_t *outlen) {
    if (!has_key) {
        memcpy(out, cipher, clen);
        *outlen = clen;
        mix_hash(cipher, clen);
        return true;
    }
    // Save ciphertext for MixHash before decrypting
    if (!hs_aead_decrypt(k, n, h, HASH_SIZE, cipher, clen, out, outlen)) {
        fprintf(stderr, "[hs] decrypt_and_hash: authentication failure\n");
        return false;
    }
    mix_hash(cipher, clen);
    n++;
    return true;
}

void SymmetricState::split(uint8_t send_key[KEY_SIZE], uint8_t recv_key[KEY_SIZE]) {
    // (temp_k1, temp_k2) = HKDF(ck, empty, 2)
    noise_hkdf(ck, nullptr, 0, 2, send_key, recv_key);
}

// ─────────────────────────────────────────────────────────────────────────────
// HandshakeState initialisation
// ─────────────────────────────────────────────────────────────────────────────

static void hs_common_init(HandshakeState &hs,
                            const uint8_t s_priv[PRIVKEY_SIZE],
                            const uint8_t s_pub[PUBKEY_SIZE],
                            const uint8_t *prologue, size_t prologue_len) {
    hs.sym.init(PROTOCOL_NAME);
    memcpy(hs.s_priv, s_priv, PRIVKEY_SIZE);
    memcpy(hs.s_pub,  s_pub,  PUBKEY_SIZE);
    memset(hs.e_pub,  0, PUBKEY_SIZE);
    memset(hs.e_priv, 0, PRIVKEY_SIZE);
    memset(hs.re,     0, PUBKEY_SIZE);
    hs.rs_known = false;
    if (prologue && prologue_len > 0)
        hs.sym.mix_hash(prologue, prologue_len);
}

void hs_init_initiator(HandshakeState &hs,
                        const uint8_t s_priv[PRIVKEY_SIZE],
                        const uint8_t s_pub[PUBKEY_SIZE],
                        const uint8_t rs_pub[PUBKEY_SIZE],
                        const uint8_t *prologue, size_t prologue_len) {
    hs.is_initiator = true;
    hs_common_init(hs, s_priv, s_pub, prologue, prologue_len);
    memcpy(hs.rs, rs_pub, PUBKEY_SIZE);
    hs.rs_known = true;
    // Pre-message: "← s" — mix the responder's known static key into h
    hs.sym.mix_hash(rs_pub, PUBKEY_SIZE);
}

void hs_init_responder(HandshakeState &hs,
                        const uint8_t s_priv[PRIVKEY_SIZE],
                        const uint8_t s_pub[PUBKEY_SIZE],
                        const uint8_t *prologue, size_t prologue_len) {
    hs.is_initiator = false;
    hs_common_init(hs, s_priv, s_pub, prologue, prologue_len);
    // Pre-message: "← s" — mix own static pubkey into h
    hs.sym.mix_hash(s_pub, PUBKEY_SIZE);
}

// ─────────────────────────────────────────────────────────────────────────────
// Message 1: Initiator → Responder
//   → e, es, s, ss
//
// Wire layout:
//   [32B e_pub]
//   [32+16B enc(s_pub)]    (EncryptAndHash with key from MixKey(es))
//   [0 +16B enc(payload)]  (empty payload — just the tag)
// ─────────────────────────────────────────────────────────────────────────────

int hs_write_msg1(HandshakeState &hs, uint8_t *buf, size_t bufsize) {
    if (bufsize < 96) return -1;  // 32 + 48 + 16

    // Generate fresh ephemeral keypair for this handshake
    if (!x25519_keygen(hs.e_priv, hs.e_pub)) {
        fprintf(stderr, "[hs] msg1: keygen failed\n"); return -1;
    }

    size_t pos = 0;

    // → e: send ephemeral pubkey in the clear, mix into h
    memcpy(buf + pos, hs.e_pub, PUBKEY_SIZE);
    hs.sym.mix_hash(hs.e_pub, PUBKEY_SIZE);
    pos += PUBKEY_SIZE;

    // → es: DH(e_priv, rs) → MixKey
    uint8_t dh[PUBKEY_SIZE];
    if (!x25519_dh(hs.e_priv, hs.rs, dh)) {
        fprintf(stderr, "[hs] msg1: es DH failed\n"); return -1;
    }
    hs.sym.mix_key(dh, PUBKEY_SIZE);

    // → s: EncryptAndHash(s_pub)  → 32 + 16 = 48 bytes
    size_t enc_len = 0;
    if (!hs.sym.encrypt_and_hash(hs.s_pub, PUBKEY_SIZE, buf + pos, &enc_len)) {
        fprintf(stderr, "[hs] msg1: encrypt s failed\n"); return -1;
    }
    pos += enc_len;  // 48

    // → ss: DH(s_priv, rs) → MixKey
    if (!x25519_dh(hs.s_priv, hs.rs, dh)) {
        fprintf(stderr, "[hs] msg1: ss DH failed\n"); return -1;
    }
    hs.sym.mix_key(dh, PUBKEY_SIZE);

    // → payload (empty): EncryptAndHash("") → just 16-byte tag
    enc_len = 0;
    if (!hs.sym.encrypt_and_hash(nullptr, 0, buf + pos, &enc_len)) {
        fprintf(stderr, "[hs] msg1: encrypt payload failed\n"); return -1;
    }
    pos += enc_len;  // 16

    return (int)pos;  // 96 bytes total
}

int hs_read_msg1(HandshakeState &hs, const uint8_t *buf, size_t len) {
    if (len < 96) {
        fprintf(stderr, "[hs] msg1: too short (%zu)\n", len); return -1;
    }

    size_t pos = 0;

    // ← e: read initiator's ephemeral pubkey
    memcpy(hs.re, buf + pos, PUBKEY_SIZE);
    hs.sym.mix_hash(hs.re, PUBKEY_SIZE);
    pos += PUBKEY_SIZE;

    // ← es: DH(s_priv, re) [responder's static, initiator's ephemeral]
    uint8_t dh[PUBKEY_SIZE];
    if (!x25519_dh(hs.s_priv, hs.re, dh)) {
        fprintf(stderr, "[hs] msg1: es DH failed\n"); return -1;
    }
    hs.sym.mix_key(dh, PUBKEY_SIZE);

    // ← s: DecryptAndHash → 48 bytes of ciphertext → 32 bytes of s_pub
    uint8_t rs_plain[PUBKEY_SIZE];
    size_t plain_len = 0;
    if (!hs.sym.decrypt_and_hash(buf + pos, 48, rs_plain, &plain_len) || plain_len != PUBKEY_SIZE) {
        fprintf(stderr, "[hs] msg1: decrypt s failed\n"); return -1;
    }
    memcpy(hs.rs, rs_plain, PUBKEY_SIZE);
    hs.rs_known = true;
    pos += 48;

    // ← ss: DH(s_priv, rs)
    if (!x25519_dh(hs.s_priv, hs.rs, dh)) {
        fprintf(stderr, "[hs] msg1: ss DH failed\n"); return -1;
    }
    hs.sym.mix_key(dh, PUBKEY_SIZE);

    // ← payload: 16-byte tag only
    uint8_t payload[16];
    plain_len = 0;
    if (!hs.sym.decrypt_and_hash(buf + pos, 16, payload, &plain_len)) {
        fprintf(stderr, "[hs] msg1: decrypt payload failed\n"); return -1;
    }

    return 0;
}

// ─────────────────────────────────────────────────────────────────────────────
// Message 2: Responder → Initiator
//   ← e, ee, se
//
// Wire layout:
//   [32B e_pub]
//   [0 +16B enc(payload)]  (empty payload — just the tag)
// ─────────────────────────────────────────────────────────────────────────────

int hs_write_msg2(HandshakeState &hs, uint8_t *buf, size_t bufsize) {
    if (bufsize < 48) return -1;  // 32 + 16

    if (!x25519_keygen(hs.e_priv, hs.e_pub)) {
        fprintf(stderr, "[hs] msg2: keygen failed\n"); return -1;
    }

    size_t pos = 0;

    // ← e
    memcpy(buf + pos, hs.e_pub, PUBKEY_SIZE);
    hs.sym.mix_hash(hs.e_pub, PUBKEY_SIZE);
    pos += PUBKEY_SIZE;

    // ← ee: DH(e_priv, re)
    uint8_t dh[PUBKEY_SIZE];
    if (!x25519_dh(hs.e_priv, hs.re, dh)) {
        fprintf(stderr, "[hs] msg2: ee DH failed\n"); return -1;
    }
    hs.sym.mix_key(dh, PUBKEY_SIZE);

    // ← se: DH(e_priv, rs)  [responder's ephemeral, initiator's static]
    if (!x25519_dh(hs.e_priv, hs.rs, dh)) {
        fprintf(stderr, "[hs] msg2: se DH failed\n"); return -1;
    }
    hs.sym.mix_key(dh, PUBKEY_SIZE);

    // ← payload (empty): just 16-byte tag
    size_t enc_len = 0;
    if (!hs.sym.encrypt_and_hash(nullptr, 0, buf + pos, &enc_len)) {
        fprintf(stderr, "[hs] msg2: encrypt payload failed\n"); return -1;
    }
    pos += enc_len;  // 16

    return (int)pos;  // 48 bytes total
}

int hs_read_msg2(HandshakeState &hs, const uint8_t *buf, size_t len) {
    if (len < 48) {
        fprintf(stderr, "[hs] msg2: too short (%zu)\n", len); return -1;
    }

    size_t pos = 0;

    // → e
    memcpy(hs.re, buf + pos, PUBKEY_SIZE);
    hs.sym.mix_hash(hs.re, PUBKEY_SIZE);
    pos += PUBKEY_SIZE;

    // → ee: DH(e_priv, re)
    uint8_t dh[PUBKEY_SIZE];
    if (!x25519_dh(hs.e_priv, hs.re, dh)) {
        fprintf(stderr, "[hs] msg2: ee DH failed\n"); return -1;
    }
    hs.sym.mix_key(dh, PUBKEY_SIZE);

    // → se: DH(s_priv, re)  [initiator's static, responder's ephemeral]
    if (!x25519_dh(hs.s_priv, hs.re, dh)) {
        fprintf(stderr, "[hs] msg2: se DH failed\n"); return -1;
    }
    hs.sym.mix_key(dh, PUBKEY_SIZE);

    // → payload: 16-byte tag
    uint8_t payload[16];
    size_t plain_len = 0;
    if (!hs.sym.decrypt_and_hash(buf + pos, 16, payload, &plain_len)) {
        fprintf(stderr, "[hs] msg2: decrypt payload failed\n"); return -1;
    }

    return 0;
}

void hs_get_traffic_keys(HandshakeState &hs,
                          uint8_t send_key[KEY_SIZE],
                          uint8_t recv_key[KEY_SIZE]) {
    // Noise Split(): responder sends with k1, initiator sends with k2.
    // We produce (k1, k2) from ck and swap based on role.
    uint8_t k1[KEY_SIZE], k2[KEY_SIZE];
    hs.sym.split(k1, k2);

    if (hs.is_initiator) {
        memcpy(send_key, k2, KEY_SIZE);   // initiator sends with k2
        memcpy(recv_key, k1, KEY_SIZE);   // initiator recvs with k1
    } else {
        memcpy(send_key, k1, KEY_SIZE);   // responder sends with k1
        memcpy(recv_key, k2, KEY_SIZE);   // responder recvs with k2
    }
}
