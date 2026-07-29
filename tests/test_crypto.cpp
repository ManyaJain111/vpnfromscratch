// test_crypto.cpp — Unit tests for AEAD encrypt/decrypt
// Tests: known-answer round-trip, tag tamper detection, nonce uniqueness.
// Returns 0 on all-pass, 1 on any failure.

#include "crypto.h"
#include "common.h"
#include <cstdio>
#include <cstring>

static int passed = 0, failed = 0;
#define EXPECT(cond, msg) do { \
    if (cond) { printf("  PASS: %s\n", msg); passed++; } \
    else       { printf("  FAIL: %s\n", msg); failed++; } \
} while(0)

// ── Test 1: basic round-trip ─────────────────────────────────────────────────
static void test_roundtrip() {
    printf("\n[test_roundtrip]\n");
    uint8_t key[32] = {};
    for (int i = 0; i < 32; i++) key[i] = (uint8_t)i;

    const char *msg = "Hello, VPN!";
    size_t msg_len  = strlen(msg);

    uint8_t cipher[256]; size_t cipher_len = 0;
    EXPECT(aead_encrypt(key, 0, nullptr, 0,
                        (const uint8_t *)msg, msg_len,
                        cipher, &cipher_len),
           "encrypt succeeds");
    EXPECT(cipher_len == msg_len + 16, "ciphertext is plaintext + 16-byte tag");

    uint8_t plain[256]; size_t plain_len = 0;
    EXPECT(aead_decrypt(key, 0, nullptr, 0,
                        cipher, cipher_len, plain, &plain_len),
           "decrypt succeeds");
    EXPECT(plain_len == msg_len, "decrypted length matches");
    EXPECT(memcmp(plain, msg, msg_len) == 0, "decrypted content matches original");
}

// ── Test 2: tag tamper detection ────────────────────────────────────────────
static void test_tamper() {
    printf("\n[test_tamper]\n");
    uint8_t key[32] = {0xAB};
    const char *msg = "sensitive data";
    uint8_t cipher[256]; size_t cipher_len = 0;
    aead_encrypt(key, 42, nullptr, 0,
                 (const uint8_t *)msg, strlen(msg),
                 cipher, &cipher_len);

    // Flip one bit in the ciphertext body
    cipher[0] ^= 0x01;
    uint8_t plain[256]; size_t plain_len = 0;
    EXPECT(!aead_decrypt(key, 42, nullptr, 0,
                         cipher, cipher_len, plain, &plain_len),
           "tampered ciphertext is rejected");

    // Restore and flip a bit in the tag instead
    cipher[0] ^= 0x01;
    cipher[cipher_len - 1] ^= 0xFF;
    EXPECT(!aead_decrypt(key, 42, nullptr, 0,
                         cipher, cipher_len, plain, &plain_len),
           "tampered tag is rejected");
}

// ── Test 3: wrong sequence number (= wrong nonce) ───────────────────────────
static void test_wrong_seq() {
    printf("\n[test_wrong_seq]\n");
    uint8_t key[32] = {0x12, 0x34};
    const char *msg = "nonce test";
    uint8_t cipher[256]; size_t cipher_len = 0;
    aead_encrypt(key, 100, nullptr, 0,
                 (const uint8_t *)msg, strlen(msg),
                 cipher, &cipher_len);

    uint8_t plain[256]; size_t plain_len = 0;
    EXPECT(!aead_decrypt(key, 101, nullptr, 0,  // wrong seq → wrong nonce
                         cipher, cipher_len, plain, &plain_len),
           "wrong seq/nonce rejected");
    EXPECT(aead_decrypt(key, 100, nullptr, 0,   // correct seq
                        cipher, cipher_len, plain, &plain_len),
           "correct seq accepted");
}

// ── Test 4: AAD binding ─────────────────────────────────────────────────────
static void test_aad() {
    printf("\n[test_aad]\n");
    uint8_t key[32] = {0xDE, 0xAD};
    uint8_t aad1[4] = {0x01, 0x02, 0x03, 0x04};
    uint8_t aad2[4] = {0xFF, 0xFE, 0xFD, 0xFC};
    const char *msg = "aad test";

    uint8_t cipher[256]; size_t cipher_len = 0;
    aead_encrypt(key, 0, aad1, 4,
                 (const uint8_t *)msg, strlen(msg),
                 cipher, &cipher_len);

    uint8_t plain[256]; size_t plain_len = 0;
    EXPECT(!aead_decrypt(key, 0, aad2, 4,  // wrong AAD
                         cipher, cipher_len, plain, &plain_len),
           "wrong AAD rejected");
    EXPECT(aead_decrypt(key, 0, aad1, 4,   // correct AAD
                        cipher, cipher_len, plain, &plain_len),
           "correct AAD accepted");
}

// ── Test 5: empty plaintext ──────────────────────────────────────────────────
static void test_empty() {
    printf("\n[test_empty]\n");
    uint8_t key[32] = {};
    uint8_t cipher[32]; size_t cipher_len = 0;
    EXPECT(aead_encrypt(key, 0, nullptr, 0, nullptr, 0, cipher, &cipher_len),
           "empty encrypt succeeds");
    EXPECT(cipher_len == 16, "empty ciphertext is just the 16-byte tag");

    uint8_t plain[32]; size_t plain_len = 0;
    EXPECT(aead_decrypt(key, 0, nullptr, 0, cipher, cipher_len, plain, &plain_len),
           "empty decrypt succeeds");
    EXPECT(plain_len == 0, "empty plaintext length is 0");
}

int main() {
    printf("=== test_crypto ===\n");
    test_roundtrip();
    test_tamper();
    test_wrong_seq();
    test_aad();
    test_empty();
    printf("\nResults: %d passed, %d failed\n", passed, failed);
    return failed ? 1 : 0;
}
