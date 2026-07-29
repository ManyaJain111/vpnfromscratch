// crypto.cpp — ChaCha20-Poly1305 AEAD using OpenSSL EVP
//
// Design choices:
//   • Uses EVP_CIPHER (chacha20-poly1305) via EVP_EncryptInit_ex2 /
//     EVP_DecryptInit_ex2 — the modern OpenSSL 3.x API.
//   • The 12-byte nonce is constructed deterministically from the 64-bit
//     sequence number: [4 zero bytes][8-byte big-endian seq].
//     This is safe because seq is strictly monotonic within a session key
//     and session keys are replaced before seq approaches 2^64.
//   • AAD (additional authenticated data) lets callers bind the packet header
//     (session_id, seq bytes) into the authentication tag. This prevents an
//     attacker from transplanting a valid ciphertext into a different session.

#include "crypto.h"
#include "common.h"
#include <openssl/evp.h>
#include <openssl/err.h>
#include <cstring>
#include <cstdio>
#include <endian.h>

// Print the OpenSSL error queue to stderr.
static void print_ssl_error(const char *context) {
    unsigned long e;
    fprintf(stderr, "[crypto] %s failed:\n", context);
    while ((e = ERR_get_error()) != 0)
        fprintf(stderr, "  %s\n", ERR_error_string(e, nullptr));
}

// Build the 12-byte IETF ChaCha20-Poly1305 nonce from a sequence number.
static void build_nonce(uint8_t nonce[NONCE_SIZE], uint64_t seq) {
    memset(nonce, 0, 4);                     // 4 zero bytes (high 32 bits)
    uint64_t seq_be = htobe64(seq);
    memcpy(nonce + 4, &seq_be, 8);           // 8-byte big-endian seq
}

bool aead_encrypt(const uint8_t key[32], uint64_t seq,
                  const uint8_t *aad, size_t aadlen,
                  const uint8_t *plain, size_t plen,
                  uint8_t *out, size_t *outlen) {
    uint8_t nonce[NONCE_SIZE];
    build_nonce(nonce, seq);

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) { print_ssl_error("EVP_CIPHER_CTX_new"); return false; }

    bool ok = false;
    int len = 0;

    // Initialise with key and nonce; cipher is chacha20-poly1305 (IETF variant)
    if (!EVP_EncryptInit_ex(ctx, EVP_chacha20_poly1305(), nullptr, nullptr, nullptr)) goto done;
    // Set nonce length (12 bytes for IETF variant)
    if (!EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, NONCE_SIZE, nullptr)) goto done;
    if (!EVP_EncryptInit_ex(ctx, nullptr, nullptr, key, nonce)) goto done;

    // Feed AAD (authenticated but not encrypted)
    if (aadlen > 0 && aad) {
        if (!EVP_EncryptUpdate(ctx, nullptr, &len, aad, (int)aadlen)) goto done;
    }

    // Encrypt plaintext
    if (!EVP_EncryptUpdate(ctx, out, &len, plain, (int)plen)) goto done;
    *outlen = (size_t)len;

    // Finalise (appends nothing for AEAD, but required to complete internal state)
    if (!EVP_EncryptFinal_ex(ctx, out + len, &len)) goto done;
    *outlen += (size_t)len;

    // Append the 16-byte Poly1305 authentication tag after the ciphertext
    if (!EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, TAG_SIZE, out + *outlen)) goto done;
    *outlen += TAG_SIZE;

    ok = true;
done:
    if (!ok) print_ssl_error("aead_encrypt");
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

bool aead_decrypt(const uint8_t key[32], uint64_t seq,
                  const uint8_t *aad, size_t aadlen,
                  const uint8_t *cipher, size_t clen,
                  uint8_t *out, size_t *outlen) {
    if (clen < TAG_SIZE) {
        fprintf(stderr, "[crypto] aead_decrypt: packet too short (%zu < %zu)\n",
                clen, TAG_SIZE);
        return false;
    }

    uint8_t nonce[NONCE_SIZE];
    build_nonce(nonce, seq);

    // The Poly1305 tag sits at the end of the buffer
    size_t ctlen = clen - TAG_SIZE;
    const uint8_t *tag = cipher + ctlen;

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) { print_ssl_error("EVP_CIPHER_CTX_new"); return false; }

    bool ok = false;
    int len = 0;

    if (!EVP_DecryptInit_ex(ctx, EVP_chacha20_poly1305(), nullptr, nullptr, nullptr)) goto done;
    if (!EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, NONCE_SIZE, nullptr)) goto done;
    if (!EVP_DecryptInit_ex(ctx, nullptr, nullptr, key, nonce)) goto done;

    // Provide the expected tag before decryption
    if (!EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG,
                              TAG_SIZE, (void *)tag)) goto done;

    // Feed AAD
    if (aadlen > 0 && aad) {
        if (!EVP_DecryptUpdate(ctx, nullptr, &len, aad, (int)aadlen)) goto done;
    }

    // Decrypt
    if (!EVP_DecryptUpdate(ctx, out, &len, cipher, (int)ctlen)) goto done;
    *outlen = (size_t)len;

    // EVP_DecryptFinal_ex performs the tag check; returns 1 on success, 0 on failure.
    if (EVP_DecryptFinal_ex(ctx, out + len, &len) != 1) {
        // Tag mismatch — packet is forged, replayed (after window), or corrupted.
        fprintf(stderr, "[crypto] aead_decrypt: authentication tag mismatch — dropping packet\n");
        EVP_CIPHER_CTX_free(ctx);
        return false;
    }
    *outlen += (size_t)len;
    ok = true;
done:
    if (!ok) print_ssl_error("aead_decrypt");
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}
